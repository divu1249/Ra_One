import ast
import asyncio
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any, Optional

from egress import check_egress_policy
from sandbox import build_clean_sandbox_env, run_python_sandbox_async
from schemas import AcceptanceCheck, AcceptanceSpec, ConfidenceLevel, ErrorClass
from web_engine import build_pinned_request_target, validate_public_url_async

try:
    import httpx  # type: ignore
except ImportError:
    httpx = None  # type: ignore


ALLOWED_VERIFIER_COMMANDS = {
    "pytest",
    "python",
    "python3",
}

MODEL_ALLOWED_VERIFIER_KINDS = {
    "python_assert",
    "python_test",
    "file_exists",
    "file_contains",
    "file_regex",
    "json_valid",
    "range_check",
}

_INLINE_EXEC_FLAG_RE = re.compile(r"^-[A-Za-z]*[cm][A-Za-z]*$")


@dataclass
class CheckResult:
    kind: str
    passed: bool
    detail: str
    error_class: ErrorClass = "logic"


@dataclass
class VerifierResult:
    passed: bool
    confidence: ConfidenceLevel
    executed_checks: int
    details: list[dict[str, Any]] = field(default_factory=list)
    failure_summary: str = ""
    error_class: ErrorClass = "logic"
    used_llm_critic_only: bool = False


def _resolve_contained_workdir_file(workdir: str, rel_target: str) -> tuple[bool, str, str]:
    raw = (rel_target or "").strip()
    if not raw or "\x00" in raw:
        return False, "", "Empty or malformed verifier target path."
    if os.path.isabs(raw) or re.match(r"^[A-Za-z]:", raw):
        return False, "", f"Absolute verifier path denied: {raw}"
    base_real = os.path.realpath(os.path.abspath(workdir))
    target_real = os.path.realpath(os.path.join(base_real, raw))
    try:
        common = os.path.commonpath([base_real, target_real])
    except ValueError:
        return False, "", f"Path escapes workdir: {raw}"
    if common != base_real or target_real == base_real:
        return False, "", f"Path escapes workdir: {raw}"
    return True, target_real, ""


def _is_trivial_noop_python(code: str) -> bool:
    """Reject empty or assertion-free proposed verifiers such as `assert True`."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return True
    asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    if not asserts:
        has_raise = any(isinstance(node, ast.Raise) for node in ast.walk(tree))
        has_call = any(isinstance(node, ast.Call) for node in ast.walk(tree))
        return not (has_raise or has_call)
    for node in asserts:
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            continue
        return False
    return True


def _validate_command_exit_zero_parts(expected_cmd: str, workdir: str) -> tuple[bool, list[str], str]:
    raw = (expected_cmd or "").strip()
    if not raw:
        return False, [], "Empty command for command_exit_zero."
    try:
        parts = shlex.split(raw)
    except ValueError as exc:
        return False, [], f"Malformed verifier command quoting: {exc}"
    if not parts:
        return False, [], "Empty command for command_exit_zero."

    prog = os.path.basename(parts[0])
    if prog not in ALLOWED_VERIFIER_COMMANDS:
        return False, [], f"Verifier command '{prog}' not in allowlist ({sorted(ALLOWED_VERIFIER_COMMANDS)})."

    args = parts[1:]
    for arg in args:
        low = arg.strip().lower()
        if _INLINE_EXEC_FLAG_RE.match(arg.strip()) or low == "--command" or low.startswith("--command="):
            return (
                False,
                [],
                f"Inline/module execution flag '{arg}' denied in command_exit_zero; use python_assert instead.",
            )
        # Disallow shell-style flag injection or path escapes in file arguments
        if not arg.startswith("-") and ("/" in arg or "\\" in arg or arg.endswith(".py")):
            ok_p, _, err_p = _resolve_contained_workdir_file(workdir, arg)
            if not ok_p:
                return False, [], err_p

    if prog in ("python", "python3") and not any(not a.startswith("-") for a in args):
        return False, [], "python command_exit_zero requires a contained script path inside workdir."

    exe = sys.executable if prog in ("python", "python3") else prog
    return True, [exe, *args], ""


def _bounded_regex_search(pattern: str, text: str, timeout_seconds: float = 2.0) -> tuple[bool, bool, str]:
    """Run regex search in an isolated scrubbed subprocess with hard wall timeout to prevent ReDoS."""
    script = (
        "import json, re, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "try:\n"
        "    matched = bool(re.search(payload['pattern'], payload['text'], re.MULTILINE))\n"
        "    print(json.dumps({'ok': True, 'matched': matched}))\n"
        "except re.error as exc:\n"
        "    print(json.dumps({'ok': False, 'error': str(exc)}))\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script],
            input=json.dumps({"pattern": pattern, "text": text[:262144]}),
            capture_output=True,
            text=True,
            timeout=max(0.2, min(float(timeout_seconds), 3.0)),
            env={"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"},
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        return False, False, f"Regex execution timed out after {min(float(timeout_seconds), 3.0):.1f}s (ReDoS protection)."

    if proc.returncode != 0:
        return False, False, f"Regex worker failed: {(proc.stderr or proc.stdout)[:200]}"
    try:
        res = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        return False, False, "Regex worker returned invalid JSON."
    if not res.get("ok"):
        return False, False, f"Invalid regex pattern: {res.get('error', 'unknown')}"
    return True, bool(res.get("matched")), ""


class DeterministicVerifier:
    """Executes deterministic machine-checkable acceptance specs before falling back to LLM Critic."""

    def __init__(
        self,
        workdir: str = ".",
        learned_tools_dir: Optional[str] = None,
        allowed_domains: Optional[set[str]] = None,
    ) -> None:
        self.workdir = os.path.realpath(os.path.abspath(workdir))
        self.learned_tools_dir = learned_tools_dir
        self.allowed_domains = {d.lower().lstrip(".") for d in allowed_domains} if allowed_domains else None

    async def _run_single_check(
        self,
        check: AcceptanceCheck,
        generated_code: str,
        execution_output: str,
        exit_code: int,
    ) -> CheckResult:
        kind = check.kind

        if kind in ("python_assert", "python_test"):
            test_code = (check.code or "").strip()
            if not test_code:
                return CheckResult(kind=kind, passed=False, detail="Verifier check has empty Python code.", error_class="request_level")
            try:
                ast.parse(test_code)
            except SyntaxError as exc:
                return CheckResult(kind=kind, passed=False, detail=f"Verifier SyntaxError: {exc}", error_class="logic")

            combined = f"{generated_code}\n\n# --- ACCEPTANCE VERIFIER ---\n{test_code}" if generated_code.strip() else test_code
            sb_res = await run_python_sandbox_async(
                combined,
                timeout_seconds=check.timeout_seconds,
                learned_tools_dir=self.learned_tools_dir,
            )
            if sb_res.success:
                return CheckResult(kind=kind, passed=True, detail=f"Sandbox verifier passed ({check.description or kind}).")
            return CheckResult(
                kind=kind,
                passed=False,
                detail=f"Sandbox verifier failed (exit {sb_res.exit_code}): {sb_res.traceback_text[:400]}",
                error_class="logic",
            )

        if kind in ("file_exists", "file_contains", "file_regex", "json_valid"):
            ok_path, abs_path, err = _resolve_contained_workdir_file(self.workdir, check.target or "")
            if not ok_path:
                return CheckResult(kind=kind, passed=False, detail=err, error_class="safety")
            if not os.path.isfile(abs_path):
                return CheckResult(kind=kind, passed=False, detail=f"Missing required file: {check.target}", error_class="logic")
            if kind == "file_exists":
                return CheckResult(kind=kind, passed=True, detail=f"File exists: {check.target}")

            def _read_file() -> str:
                with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
                    return f.read(262144)

            text = await asyncio.to_thread(_read_file)
            if kind == "file_contains":
                needle = check.expected or ""
                if needle in text:
                    return CheckResult(kind=kind, passed=True, detail=f"File '{check.target}' contains expected text.")
                return CheckResult(kind=kind, passed=False, detail=f"File '{check.target}' missing substring '{needle[:80]}'.", error_class="logic")

            if kind == "file_regex":
                pattern = check.expected or ""
                ok_rx, matched, rx_err = await asyncio.to_thread(
                    _bounded_regex_search,
                    pattern,
                    text,
                    min(float(check.timeout_seconds), 2.5),
                )
                if not ok_rx:
                    return CheckResult(kind=kind, passed=False, detail=rx_err, error_class="safety")
                if matched:
                    return CheckResult(kind=kind, passed=True, detail=f"File '{check.target}' matched pattern.")
                return CheckResult(kind=kind, passed=False, detail=f"File '{check.target}' did not match regex '{pattern[:80]}'.", error_class="logic")

            if kind == "json_valid":
                try:
                    parsed = json.loads(text)
                    if check.expected:
                        expected_obj = json.loads(check.expected)
                        if isinstance(expected_obj, dict) and isinstance(parsed, dict):
                            for k, v in expected_obj.items():
                                if parsed.get(k) != v:
                                    return CheckResult(
                                        kind=kind,
                                        passed=False,
                                        detail=f"JSON field '{k}' expected {v!r}, got {parsed.get(k)!r}.",
                                        error_class="logic",
                                    )
                    return CheckResult(kind=kind, passed=True, detail=f"File '{check.target}' is valid JSON.")
                except Exception as exc:
                    return CheckResult(kind=kind, passed=False, detail=f"Invalid JSON in '{check.target}': {exc}", error_class="logic")

        if kind == "range_check":
            source_text = execution_output
            if check.target:
                ok_path, abs_path, err = _resolve_contained_workdir_file(self.workdir, check.target)
                if not ok_path:
                    return CheckResult(kind=kind, passed=False, detail=err, error_class="safety")
                if not os.path.isfile(abs_path):
                    return CheckResult(kind=kind, passed=False, detail=f"Range target file missing: {check.target}", error_class="logic")
                source_text = await asyncio.to_thread(lambda: open(abs_path, "r", encoding="utf-8", errors="replace").read(65536))

            pattern = check.expected or r"[-+]?\d+(?:\.\d+)?"
            matches = re.findall(pattern, source_text)
            if not matches:
                return CheckResult(kind=kind, passed=False, detail="No numeric reading found for range_check.", error_class="logic")
            raw_num = matches[-1]
            if isinstance(raw_num, tuple):
                raw_num = raw_num[-1]
            try:
                val = float(raw_num)
            except ValueError:
                return CheckResult(kind=kind, passed=False, detail=f"Unparseable numeric reading: {raw_num!r}", error_class="logic")
            if check.min_val is not None and val < check.min_val:
                return CheckResult(kind=kind, passed=False, detail=f"Reading {val} < minimum {check.min_val}.", error_class="logic")
            if check.max_val is not None and val > check.max_val:
                return CheckResult(kind=kind, passed=False, detail=f"Reading {val} > maximum {check.max_val}.", error_class="logic")
            return CheckResult(kind=kind, passed=True, detail=f"Reading {val} is within [{check.min_val}, {check.max_val}].")

        if kind == "http_check":
            url = (check.target or "").strip()
            egress_ok, egress_msg = check_egress_policy(url, allowed_domains=self.allowed_domains)
            if not egress_ok:
                return CheckResult(kind=kind, passed=False, detail=egress_msg, error_class="safety")
            allowed, reason, pinned_ips = await validate_public_url_async(url, resolve_dns=True)
            if not allowed or not pinned_ips:
                return CheckResult(kind=kind, passed=False, detail=reason or "SSRF guard blocked URL", error_class="safety")
            if httpx is None:
                return CheckResult(kind=kind, passed=False, detail="httpx unavailable for http_check.", error_class="environmental")
            try:
                pinned_url, pin_headers, extensions = build_pinned_request_target(url, pinned_ips[0])
                async with httpx.AsyncClient(timeout=float(check.timeout_seconds), follow_redirects=False) as client:
                    req = client.build_request("GET", pinned_url, headers=pin_headers, extensions=extensions)
                    resp = await client.send(req)
                expected_status = int(check.expected) if (check.expected and check.expected.isdigit()) else 200
                if resp.status_code == expected_status:
                    return CheckResult(kind=kind, passed=True, detail=f"HTTP {resp.status_code} matched {expected_status}.")
                return CheckResult(
                    kind=kind,
                    passed=False,
                    detail=f"HTTP status {resp.status_code} != expected {expected_status}.",
                    error_class="logic",
                )
            except Exception as exc:
                return CheckResult(kind=kind, passed=False, detail=f"http_check error: {exc}", error_class="transient")

        if kind == "command_exit_zero":
            ok_cmd, argv, cmd_err = _validate_command_exit_zero_parts(check.expected or "", self.workdir)
            if not ok_cmd:
                return CheckResult(kind=kind, passed=False, detail=cmd_err, error_class="safety")

            scrubbed_env = build_clean_sandbox_env(self.workdir)
            if os.environ.get("PATH"):
                scrubbed_env["PATH"] = os.environ["PATH"]

            def _run_cmd() -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    argv,
                    cwd=self.workdir,
                    capture_output=True,
                    text=True,
                    timeout=check.timeout_seconds,
                    shell=False,
                    env=scrubbed_env,
                    start_new_session=True,
                )

            try:
                proc = await asyncio.to_thread(_run_cmd)
                if proc.returncode == 0:
                    return CheckResult(kind=kind, passed=True, detail=f"Command passed: {' '.join(argv)}")
                return CheckResult(
                    kind=kind,
                    passed=False,
                    detail=f"Command failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[:400]}",
                    error_class="logic",
                )
            except subprocess.TimeoutExpired:
                return CheckResult(kind=kind, passed=False, detail="Command timed out.", error_class="transient")
            except FileNotFoundError as exc:
                return CheckResult(kind=kind, passed=False, detail=f"Command missing: {exc}", error_class="environmental")

        return CheckResult(kind=kind, passed=False, detail=f"Unsupported verifier kind: {kind}", error_class="request_level")

    async def verify(
        self,
        spec: Optional[AcceptanceSpec],
        generated_code: str = "",
        execution_output: str = "",
        exit_code: int = 0,
        traceback_text: str = "",
        proposed_verifier: Optional[AcceptanceCheck] = None,
    ) -> VerifierResult:
        raw_checks = list(spec.checks) if spec else []
        checks: list[AcceptanceCheck] = [
            chk if isinstance(chk, AcceptanceCheck) else AcceptanceCheck.model_validate(chk)
            for chk in raw_checks
        ]

        used_proposed = False
        # Model-proposed verifiers only allowed when spec has no explicit checks;
        # command_exit_zero and http_check are never permitted from model proposals (D1).
        if not checks and proposed_verifier is not None:
            pv = (
                proposed_verifier
                if isinstance(proposed_verifier, AcceptanceCheck)
                else AcceptanceCheck.model_validate(proposed_verifier)
            )
            if pv.kind not in MODEL_ALLOWED_VERIFIER_KINDS:
                return VerifierResult(
                    passed=False,
                    confidence="low",
                    executed_checks=0,
                    details=[{"kind": pv.kind, "passed": False, "detail": f"Model-proposed verifier kind '{pv.kind}' denied."}],
                    failure_summary=f"Model-proposed verifier kind '{pv.kind}' is not permitted.",
                    error_class="safety",
                )
            if pv.kind in ("python_assert", "python_test"):
                if _is_trivial_noop_python(pv.code or ""):
                    return VerifierResult(
                        passed=False,
                        confidence="low",
                        executed_checks=0,
                        details=[{"kind": pv.kind, "passed": False, "detail": "Trivial/empty proposed verifier rejected."}],
                        failure_summary="Proposed Python verifier lacked non-trivial assertions.",
                        error_class="logic",
                    )
            used_proposed = True
            checks.append(pv)

        if not checks:
            if spec and spec.require_executable_check:
                return VerifierResult(
                    passed=False,
                    confidence="low",
                    executed_checks=0,
                    details=[],
                    failure_summary="Task requires an executable acceptance check, but none was provided.",
                    error_class="request_level",
                    used_llm_critic_only=False,
                )
            return VerifierResult(
                passed=(exit_code == 0 and not traceback_text.strip()),
                confidence="low",
                executed_checks=0,
                details=[],
                failure_summary=traceback_text.strip() or "",
                error_class="logic",
                used_llm_critic_only=True,
            )

        if exit_code != 0 and traceback_text.strip():
            return VerifierResult(
                passed=False,
                confidence="medium" if used_proposed else "high",
                executed_checks=0,
                details=[{"kind": "execution", "passed": False, "detail": traceback_text[:400]}],
                failure_summary=f"Execution failed prior to verifier (exit {exit_code}): {traceback_text[:300]}",
                error_class="logic",
            )

        results: list[CheckResult] = []
        for chk in checks:
            res = await self._run_single_check(
                chk,
                generated_code=generated_code,
                execution_output=execution_output,
                exit_code=exit_code,
            )
            results.append(res)

        all_passed = all(r.passed for r in results)
        failed = [r for r in results if not r.passed]
        first_err_cls: ErrorClass = failed[0].error_class if failed else "logic"
        summary = "; ".join(f"[{r.kind}] {r.detail}" for r in failed)

        confidence: ConfidenceLevel = "medium" if used_proposed else "high"
        if not all_passed and used_proposed:
            confidence = "low"

        return VerifierResult(
            passed=all_passed,
            confidence=confidence,
            executed_checks=len(results),
            details=[{"kind": r.kind, "passed": r.passed, "detail": r.detail, "error_class": r.error_class} for r in results],
            failure_summary=summary,
            error_class=first_err_cls,
            used_llm_critic_only=False,
        )
