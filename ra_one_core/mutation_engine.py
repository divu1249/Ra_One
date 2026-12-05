import ast
import asyncio
import contextlib
import difflib
import hashlib
import hmac
import importlib
import json
import logging
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

logger = logging.getLogger("ra_one.mutation")

from sandbox import run_python_sandbox, run_python_sandbox_async

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]


IMMUTABLE_KERNEL_FILES = {
    "mutation_engine.py",
    "ra_one_core/mutation_engine.py",
    "sandbox.py",
    "ra_one_core/sandbox.py",
    "sandbox_runner.py",
    "ra_one_core/sandbox_runner.py",
    "security.py",
    "ra_one_core/security.py",
    "hydra_router.py",
    "ra_one_core/hydra_router.py",
    "agent_graph.py",
    "ra_one_core/agent_graph.py",
    "main.py",
    "ra_one_core/main.py",
    "learning_engine.py",
    "ra_one_core/learning_engine.py",
    "web_engine.py",
    "ra_one_core/web_engine.py",
    "memory_store.py",
    "ra_one_core/memory_store.py",
    "schemas.py",
    "ra_one_core/schemas.py",
    "checkpoint_store.py",
    "ra_one_core/checkpoint_store.py",
    "tools_policy.py",
    "ra_one_core/tools_policy.py",
    "verifiers.py",
    "ra_one_core/verifiers.py",
    "hardware_watchdog.py",
    "ra_one_core/hardware_watchdog.py",
    "cli.py",
    "ra_one_core/cli.py",
    "env_manager.py",
    "ra_one_core/env_manager.py",
    "redaction.py",
    "ra_one_core/redaction.py",
    "egress.py",
    "ra_one_core/egress.py",
    "workspace_manager.py",
    "ra_one_core/workspace_manager.py",
    "reasoning.py",
    "ra_one_core/reasoning.py",
    "audit_log.py",
    "ra_one_core/audit_log.py",
    "token_optimizer.py",
    "ra_one_core/token_optimizer.py",
    "grounding.py",
    "ra_one_core/grounding.py",
    "self_healing.py",
    "ra_one_core/self_healing.py",
    "profiles.py",
    "ra_one_core/profiles.py",
    "media.py",
    "ra_one_core/media.py",
    "skills_registry.py",
    "ra_one_core/skills_registry.py",
    "operator_service.py",
    "ra_one_core/operator_service.py",
    "security_pack.py",
    "ra_one_core/security_pack.py",
    "telemetry.py",
    "ra_one_core/telemetry.py",
    "simulation.py",
    "ra_one_core/simulation.py",
    "security_scope.toml",
    "raone.py",
    "ra_one_core/raone.py",
    "version.py",
    "ra_one_core/version.py",
    "version",
    "changelog.md",
    "dockerfile",
    "ra_one_core/dockerfile",
    "requirements.txt",
    "ra_one_core/requirements.txt",
    "docker-compose.yml",
    "server.ts",
    "package.json",
    ".env",
    ".env.local",
    ".gitignore",
}

IMMUTABLE_BASENAMES = {
    "mutation_engine.py",
    "sandbox.py",
    "sandbox_runner.py",
    "security.py",
    "hydra_router.py",
    "agent_graph.py",
    "main.py",
    "learning_engine.py",
    "web_engine.py",
    "memory_store.py",
    "schemas.py",
    "checkpoint_store.py",
    "tools_policy.py",
    "verifiers.py",
    "hardware_watchdog.py",
    "cli.py",
    "env_manager.py",
    "redaction.py",
    "egress.py",
    "workspace_manager.py",
    "reasoning.py",
    "audit_log.py",
    "token_optimizer.py",
    "grounding.py",
    "self_healing.py",
    "profiles.py",
    "media.py",
    "skills_registry.py",
    "operator_service.py",
    "security_pack.py",
    "telemetry.py",
    "simulation.py",
    "security_scope.toml",
    "raone.py",
    "version.py",
    "version",
    "changelog.md",
    "dockerfile",
    "requirements.txt",
    "docker-compose.yml",
    "server.ts",
    "package.json",
    ".env",
    ".env.local",
    ".gitignore",
}

TIER_B_CORE_FILES = {
    "hydra_router.py",
    "ra_one_core/hydra_router.py",
    "agent_graph.py",
    "ra_one_core/agent_graph.py",
    "learning_engine.py",
    "ra_one_core/learning_engine.py",
    "web_engine.py",
    "ra_one_core/web_engine.py",
    "memory_store.py",
    "ra_one_core/memory_store.py",
    "schemas.py",
    "ra_one_core/schemas.py",
}

TIER_C_IMMUTABLE_FILES = {
    "supervisor.py",
    "ra_one_core/supervisor.py",
    "hardware_watchdog.py",
    "ra_one_core/hardware_watchdog.py",
    "mutation_engine.py",
    "ra_one_core/mutation_engine.py",
    "sandbox.py",
    "ra_one_core/sandbox.py",
    "sandbox_runner.py",
    "ra_one_core/sandbox_runner.py",
    "security.py",
    "ra_one_core/security.py",
    "checkpoint_store.py",
    "ra_one_core/checkpoint_store.py",
    "tools_policy.py",
    "ra_one_core/tools_policy.py",
    "verifiers.py",
    "ra_one_core/verifiers.py",
    "main.py",
    "ra_one_core/main.py",
    "cli.py",
    "ra_one_core/cli.py",
    "env_manager.py",
    "ra_one_core/env_manager.py",
    "redaction.py",
    "ra_one_core/redaction.py",
    "egress.py",
    "ra_one_core/egress.py",
    "workspace_manager.py",
    "ra_one_core/workspace_manager.py",
    "reasoning.py",
    "ra_one_core/reasoning.py",
    "audit_log.py",
    "ra_one_core/audit_log.py",
    "token_optimizer.py",
    "ra_one_core/token_optimizer.py",
    "grounding.py",
    "ra_one_core/grounding.py",
    "self_healing.py",
    "ra_one_core/self_healing.py",
    "profiles.py",
    "ra_one_core/profiles.py",
    "media.py",
    "ra_one_core/media.py",
    "skills_registry.py",
    "ra_one_core/skills_registry.py",
    "operator_service.py",
    "ra_one_core/operator_service.py",
    "security_pack.py",
    "ra_one_core/security_pack.py",
    "telemetry.py",
    "ra_one_core/telemetry.py",
    "simulation.py",
    "ra_one_core/simulation.py",
    "security_scope.toml",
    "raone.py",
    "ra_one_core/raone.py",
    "version.py",
    "ra_one_core/version.py",
    "version",
    "changelog.md",
    "dockerfile",
    "ra_one_core/dockerfile",
    "requirements.txt",
    "ra_one_core/requirements.txt",
    "docker-compose.yml",
    "server.ts",
    "package.json",
    ".env",
    ".env.local",
    ".gitignore",
}

IMMUTABLE_PACKAGE_PREFIXES = (
    "runtime/",
    "ra_one_core/runtime/",
    "supervisor/",
    "ra_one_core/supervisor/",
    "providers/",
    "ra_one_core/providers/",
    "adapters/",
    "ra_one_core/adapters/",
)

ALLOWED_MUTATION_PREFIXES = (
    "tools/learned/",
    "strategies/",
    "prompts/",
    "sandbox_probe.py",
    "ra_one_core/tools/learned/",
    "ra_one_core/strategies/",
    "ra_one_core/prompts/",
    "ra_one_core/sandbox_probe.py",
)

NEW_FILE_MARKER = "__RAONE_NEW_FILE_MARKER__"
MAX_LEDGER_RECORDS = 100


class LedgerCorruptError(RuntimeError):
    """Raised when the mutation ledger JSON is corrupt and quarantined."""


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _compute_tree_sha256(root_dir: str) -> str:
    root_real = os.path.realpath(os.path.abspath(root_dir))
    h = hashlib.sha256()
    ignore_dirs = {".git", "__pycache__", ".raone_snapshots", ".raone_releases", ".raone_candidates", "data", "node_modules"}
    for cur_root, dirs, files in os.walk(root_real):
        dirs[:] = sorted(d for d in dirs if d not in ignore_dirs)
        for fname in sorted(files):
            fpath = os.path.join(cur_root, fname)
            if os.path.islink(fpath):
                continue
            rel = os.path.relpath(fpath, root_real).replace("\\", "/")
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            try:
                with open(fpath, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        h.update(chunk)
            except OSError as exc:
                logger.debug("Skipping unreadable file during tree digest (%s): %s", rel, exc)
                continue
            h.update(b"\x00")
    return h.hexdigest()


def _is_in_immutable_package(rel_lower: str) -> bool:
    for prefix in IMMUTABLE_PACKAGE_PREFIXES:
        if rel_lower.startswith(prefix) or rel_lower == prefix.rstrip("/"):
            return True
    return False


def _is_within_allowed_prefixes(rel_lower: str) -> bool:
    for prefix in ALLOWED_MUTATION_PREFIXES:
        p = prefix.lower()
        if p.endswith("/"):
            if rel_lower.startswith(p) and len(rel_lower) > len(p):
                return True
        elif rel_lower == p:
            return True
    return False


@dataclass
class MutationRecord:
    mutation_id: str
    target_file: str
    diff: str
    snapshot_path: Optional[str]
    status: str  # "staged" | "applied" | "rolled_back" | "blocked" | "failed"
    report: str
    proposed_code: str = ""
    code_sha256: str = ""
    base_sha256: str = ""
    critic_approved: bool = False
    approval_sig: str = ""
    created_at: float = field(default_factory=time.time)


class MutationEngine:
    """Atomic 5-step reversible self-mutation engine with strict allowlist & kernel locks."""

    def __init__(
        self,
        base_dir: str = ".",
        snapshots_dir: str = ".raone_snapshots",
        ledger_path: str = ".raone_snapshots/mutations_ledger.json",
        approval_secret: Optional[bytes] = None,
    ) -> None:
        self.base_dir = os.path.realpath(os.path.abspath(base_dir))
        self.snapshots_dir = os.path.realpath(os.path.join(self.base_dir, snapshots_dir))
        self.ledger_path = os.path.realpath(os.path.join(self.base_dir, ledger_path))
        self._lock_file_path = os.path.join(self.snapshots_dir, "mutations_ledger.lock")
        self._thread_lock = threading.Lock()
        if approval_secret is not None:
            self._approval_secret = approval_secret
            self._ephemeral_secret = False
        else:
            env_secret = os.getenv("RA_ONE_APPROVAL_SECRET", "").strip()
            if env_secret:
                self._approval_secret = hashlib.sha256(f"raone-approval-v2:{env_secret}".encode("utf-8")).digest()
                self._ephemeral_secret = False
            else:
                require_persistent = (
                    self.is_live_mutations_enabled()
                    or os.getenv("RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET", "false").strip().lower() == "true"
                )
                if require_persistent:
                    raise RuntimeError(
                        "FATAL: RA_ONE_APPROVAL_SECRET is required when ALLOW_LIVE_MUTATIONS=true or RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET=true."
                    )
                self._approval_secret = secrets.token_bytes(32)
                self._ephemeral_secret = True

    @contextmanager
    def _ledger_lock(self) -> Iterator[None]:
        os.makedirs(self.snapshots_dir, exist_ok=True)
        with self._thread_lock:
            if fcntl is None:
                yield
                return
            with open(self._lock_file_path, "a+", encoding="utf-8") as lock_handle:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _normalize_rel(target_file: str) -> tuple[bool, str, str]:
        raw = (target_file or "").strip()
        if not raw or "\x00" in raw:
            return False, "", "Empty or malformed path rejected."

        slashed = raw.replace("\\", "/")
        if slashed.startswith("/") or re.match(r"^[A-Za-z]:", slashed):
            return False, "", f"Absolute path '{raw}' is prohibited."

        # Strip explicit leading './' segments without corrupting dotfiles like '.env'
        trimmed = re.sub(r"^(?:\./)+", "", slashed)
        raw_parts = [p for p in trimmed.split("/") if p]
        if any(p == ".." for p in raw_parts):
            return False, "", f"Path traversal ('..') detected in '{raw}'."

        normed = posixpath.normpath(trimmed)
        if normed in ("", ".", "..") or normed.startswith("../") or normed.startswith("/"):
            return False, "", f"Path escapes workspace root: '{raw}'."

        return True, normed, ""

    def _resolve_contained_path(self, rel: str) -> tuple[bool, str, str]:
        target_joined = os.path.join(self.base_dir, rel)
        target_real = os.path.realpath(target_joined)
        try:
            common = os.path.commonpath([self.base_dir, target_real])
        except ValueError:
            return False, "", f"CONTAINMENT FAULT: Path '{rel}' outside workspace root."

        if common != self.base_dir or target_real == self.base_dir:
            return False, "", f"CONTAINMENT FAULT: Path '{rel}' escapes workspace root."

        resolved_rel = os.path.relpath(target_real, self.base_dir).replace("\\", "/")
        return True, target_real, resolved_rel

    def is_locked_file(self, target_file: str) -> tuple[bool, str]:
        ok, rel, err = self._normalize_rel(target_file)
        if not ok:
            return True, f"IMMUTABLE KERNEL LOCK: {err}"

        contained, _real_abs, resolved_rel = self._resolve_contained_path(rel)
        if not contained:
            return True, resolved_rel

        candidates_to_check = {rel.lower(), resolved_rel.lower()}
        for cand in candidates_to_check:
            base_name = posixpath.basename(cand)
            if (
                cand in IMMUTABLE_KERNEL_FILES
                or base_name in IMMUTABLE_BASENAMES
                or _is_in_immutable_package(cand)
                or ".raone_snapshots" in cand.split("/")
                or ".git" in cand.split("/")
                or cand.startswith("server/")
            ):
                return True, f"IMMUTABLE KERNEL LOCK: Modifications to '{rel}' are strictly prohibited."

        # Allowlist enforcement: BOTH logical normalized path and symlink-resolved relative path must match
        for cand in candidates_to_check:
            if not _is_within_allowed_prefixes(cand):
                return (
                    True,
                    f"ALLOWLIST POLICY LOCK: '{rel}' is outside allowed mutation prefixes ({', '.join(ALLOWED_MUTATION_PREFIXES)}).",
                )

        # Explicitly reject overwriting learned tool registry metadata via raw mutation
        if rel.lower().endswith("/registry.json") or resolved_rel.lower().endswith("/registry.json"):
            return True, "ALLOWLIST POLICY LOCK: Direct mutation of tool registry.json is prohibited."

        return False, ""

    def classify_tier(self, target_file: str) -> str:
        ok, rel, _ = self._normalize_rel(target_file)
        if not ok:
            return "C"
        lower = rel.lower()
        base = posixpath.basename(lower)
        if (
            lower in TIER_C_IMMUTABLE_FILES
            or base in {posixpath.basename(p) for p in TIER_C_IMMUTABLE_FILES}
            or _is_in_immutable_package(lower)
        ):
            return "C"
        if lower in TIER_B_CORE_FILES or base in {posixpath.basename(p) for p in TIER_B_CORE_FILES}:
            return "B"
        if _is_within_allowed_prefixes(lower):
            return "A"
        return "C"

    def stage_tier_b_candidate(
        self,
        target_file: str,
        new_code: str,
        releases_root: str = ".raone_releases",
        test_cmd: Optional[list[str]] = None,
        canary_code: Optional[str] = None,
        candidates_root: Optional[str] = None,
    ) -> dict[str, Any]:
        """Stage a Tier-B core mutation in an isolated worktree/candidate dir (NEVER writes to live tree)."""
        ok, rel, err = self._normalize_rel(target_file)
        if not ok:
            return {"ok": False, "error": err}

        tier = self.classify_tier(rel)
        if tier == "C":
            return {"ok": False, "error": f"TIER_C IMMUTABLE LOCK: '{rel}' cannot be mutated even as a candidate."}
        if tier != "B":
            return {"ok": False, "error": f"'{rel}' is Tier {tier}; use stage_and_verify for Tier A."}

        if rel.endswith(".py"):
            syntax_ok, syntax_err = self._check_python_syntax(new_code, rel)
            if not syntax_ok:
                return {"ok": False, "error": f"Tier-B candidate syntax error: {syntax_err}"}

        cand_id = f"cand_{int(time.time() * 1000)}_{secrets.token_hex(3)}"
        eff_root = (candidates_root or os.getenv("RA_ONE_CANDIDATES_DIR", "").strip() or releases_root).strip()
        if os.path.isabs(eff_root):
            rel_root = os.path.realpath(eff_root)
        else:
            rel_root = os.path.realpath(os.path.join(self.base_dir, eff_root))
        os.makedirs(rel_root, exist_ok=True)
        cand_dir = os.path.join(rel_root, cand_id)

        used_git_worktree = False
        git_dir = os.path.join(self.base_dir, ".git")
        if os.path.isdir(git_dir):
            wt = subprocess.run(
                ["git", "worktree", "add", "--detach", cand_dir, "HEAD"],
                cwd=self.base_dir,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if wt.returncode == 0:
                used_git_worktree = True

        if not used_git_worktree:
            shutil.copytree(
                self.base_dir,
                cand_dir,
                ignore=shutil.ignore_patterns(
                    ".git",
                    ".raone_releases",
                    ".raone_snapshots",
                    ".raone_candidates",
                    "data",
                    "__pycache__",
                    "node_modules",
                ),
            )

        cand_target = os.path.realpath(os.path.join(cand_dir, rel))
        cand_root_real = os.path.realpath(cand_dir)
        if os.path.commonpath([cand_root_real, cand_target]) != cand_root_real:
            return {"ok": False, "error": f"Candidate containment fault for '{rel}'."}
        os.makedirs(os.path.dirname(cand_target), exist_ok=True)
        self._atomic_write_text(cand_target, new_code)

        # Verify py_compile + optional test suite + optional canary inside candidate dir
        if rel.endswith(".py"):
            comp = subprocess.run([sys.executable, "-m", "py_compile", cand_target], capture_output=True, text=True, timeout=10)
            if comp.returncode != 0:
                return {"ok": False, "candidate_dir": cand_dir, "error": f"Candidate py_compile failed: {comp.stderr}"}

        if test_cmd:
            t_proc = subprocess.run(test_cmd, cwd=cand_dir, capture_output=True, text=True, timeout=30, shell=False)
            if t_proc.returncode != 0:
                return {
                    "ok": False,
                    "candidate_dir": cand_dir,
                    "error": f"Candidate test suite failed (exit {t_proc.returncode}): {(t_proc.stderr or t_proc.stdout)[:400]}",
                }

        if canary_code:
            canary_res = run_python_sandbox(canary_code, timeout_seconds=10, learned_tools_dir="")
            if not canary_res.success:
                return {
                    "ok": False,
                    "candidate_dir": cand_dir,
                    "error": f"Candidate canary failed: {canary_res.traceback_text[:400]}",
                }

        cand_sha = _compute_tree_sha256(cand_dir)
        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            ledger.append(
                {
                    "mutation_id": cand_id,
                    "tier": "B",
                    "target_file": rel,
                    "candidate_dir": cand_dir,
                    "candidate_sha256": cand_sha,
                    "used_git_worktree": used_git_worktree,
                    "code_sha256": _sha256_text(new_code),
                    "status": "candidate_verified",
                    "created_at": time.time(),
                }
            )
            self._save_ledger_unlocked(ledger)

        return {
            "ok": True,
            "mutation_id": cand_id,
            "tier": "B",
            "target_file": rel,
            "candidate_dir": cand_dir,
            "candidate_sha256": cand_sha,
            "used_git_worktree": used_git_worktree,
            "status": "candidate_verified",
        }

    def promote_tier_b_e2e(
        self,
        target_file: str,
        new_code: str,
        release_manager: Optional[Any] = None,
        health_check_fn: Optional[Any] = None,
        releases_root: str = ".raone_releases",
        candidates_root: Optional[str] = None,
        test_cmd: Optional[list[str]] = None,
        canary_code: Optional[str] = None,
        audit_fn: Optional[Any] = None,
        ipc_client: Optional[Any] = None,
        policy_context: Optional[Any] = None,
        post_flip_check_code: Optional[str] = None,
        approval_token: str = "",
        staged_result: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """End-to-end Tier-B evolution: policy -> stage candidate -> operator approval -> supervisor promote/auto-revert (R8/S1)."""
        _ = post_flip_check_code
        if not self.is_live_mutations_enabled():
            return {
                "ok": False,
                "stage": "policy",
                "reverted": False,
                "error": "ALLOW_LIVE_MUTATIONS=true is required for end-to-end Tier-B promotion.",
            }

        if policy_context is not None:
            from tools_policy import PolicyEngine

            decision = PolicyEngine().authorize(
                "promote_tier_b",
                {"target_file": target_file, "code_sha256": _sha256_text(new_code)},
                policy_context,
            )
            if not decision.allowed:
                return {
                    "ok": False,
                    "stage": "policy",
                    "reverted": False,
                    "error": decision.reason,
                }

        effective_ipc = ipc_client
        if effective_ipc is None:
            sock_path = os.getenv("RA_ONE_SUPERVISOR_SOCKET", "").strip()
            if sock_path:
                from supervisor.ipc import SupervisorIPCClient

                effective_ipc = SupervisorIPCClient(socket_path=sock_path)

        use_ipc = effective_ipc is not None and getattr(effective_ipc, "configured", False)
        if staged_result is not None:
            staged = dict(staged_result)
        else:
            staged = self.stage_tier_b_candidate(
                target_file=target_file,
                new_code=new_code,
                releases_root=releases_root,
                candidates_root=candidates_root,
                test_cmd=None if use_ipc else test_cmd,
                canary_code=None if use_ipc else canary_code,
            )
        if not staged.get("ok"):
            return {
                "ok": False,
                "stage": "stage_and_canary",
                "reverted": False,
                "error": staged.get("error", "Tier-B staging/canary failed"),
                "staged": staged,
            }

        cand_dir = str(staged["candidate_dir"])
        cand_sha = str(staged["candidate_sha256"])

        # Preferred split-process path: supervisor validates operator approval token and runs supervisor-side policy in sandbox_runner.
        if use_ipc:
            prom = effective_ipc.promote_candidate(
                candidate_dir=cand_dir,
                target_file=str(staged["target_file"]),
                expected_sha256=cand_sha,
                mutation_id=str(staged["mutation_id"]),
                approval_token=approval_token,
            )
            if not prom.get("ok"):
                return {
                    "ok": False,
                    "stage": str(prom.get("stage") or "supervisor_promote"),
                    "reverted": bool(prom.get("reverted", False)),
                    "mutation_id": staged["mutation_id"],
                    "candidate_dir": cand_dir,
                    "candidate_sha256": cand_sha,
                    "active_release": prom.get("active_release"),
                    "error": str(prom.get("error") or "Supervisor IPC promotion failed"),
                }
            return {
                "ok": True,
                "stage": "promoted",
                "reverted": False,
                "mutation_id": staged["mutation_id"],
                "candidate_dir": cand_dir,
                "candidate_sha256": cand_sha,
                "active_release": prom.get("active_release"),
                "last_known_good": prom.get("last_known_good"),
            }

        # Fallback for single-process unit tests only when IPC is not configured and explicit release_manager provided
        if release_manager is None:
            return {
                "ok": False,
                "stage": "supervisor_ipc",
                "reverted": False,
                "mutation_id": staged["mutation_id"],
                "candidate_dir": cand_dir,
                "error": "Supervisor IPC socket (RA_ONE_SUPERVISOR_SOCKET) or explicit release_manager is required.",
            }

        effective_audit_fn = audit_fn
        if effective_audit_fn is None:
            from audit_log import AuditLogger, default_tier_b_auditor

            auditor_log = AuditLogger(os.path.join(self.base_dir, "data", "audit_log.jsonl"))
            effective_audit_fn = lambda cdir, tfile, code: default_tier_b_auditor(cdir, tfile, code, audit_logger=auditor_log)

        if effective_audit_fn is not None:
            try:
                audit_res = effective_audit_fn(cand_dir, target_file, new_code)
            except Exception as exc:
                audit_res = {"approved": False, "reason": str(exc)}
            if isinstance(audit_res, bool):
                approved = audit_res
                audit_reason = "" if approved else "Independent audit rejected Tier-B candidate."
            elif isinstance(audit_res, dict):
                approved = bool(audit_res.get("approved"))
                audit_reason = str(audit_res.get("reason") or audit_res.get("error") or "Independent audit rejected Tier-B candidate.")
            else:
                approved = bool(audit_res)
                audit_reason = "Independent audit rejected Tier-B candidate."
            if not approved:
                return {
                    "ok": False,
                    "stage": "independent_audit",
                    "reverted": False,
                    "mutation_id": staged["mutation_id"],
                    "candidate_dir": cand_dir,
                    "error": audit_reason,
                }

        check_fn = health_check_fn or (lambda _cur: True)
        prom = release_manager.promote_release(cand_dir, check_fn)
        if not prom.get("ok"):
            return {
                "ok": False,
                "stage": "supervisor_promote",
                "reverted": bool(prom.get("reverted", False)),
                "mutation_id": staged["mutation_id"],
                "candidate_dir": cand_dir,
                "active_release": prom.get("active_release"),
                "error": prom.get("error", "Supervisor promotion failed"),
            }

        return {
            "ok": True,
            "stage": "promoted",
            "reverted": False,
            "mutation_id": staged["mutation_id"],
            "candidate_dir": cand_dir,
            "candidate_sha256": cand_sha,
            "active_release": prom.get("active_release"),
            "last_known_good": prom.get("last_known_good"),
        }

    def is_audit_blocked_path(self, target_file: str) -> tuple[bool, str]:
        """Denylist for audit_code reads: blocks secrets, kernel internals, DBs, ledgers, and traversal."""
        ok, rel, err = self._normalize_rel(target_file)
        if not ok:
            return True, f"AUDIT ACCESS DENIED: {err}"

        contained, _real_abs, resolved_rel = self._resolve_contained_path(rel)
        if not contained:
            return True, f"AUDIT ACCESS DENIED: {resolved_rel}"

        sensitive_exts = (".db", ".sqlite", ".sqlite3", ".bak", ".key", ".pem", ".p12", ".pfx", ".pyc")
        for cand in (rel.lower(), resolved_rel.lower()):
            base_name = posixpath.basename(cand)
            parts = cand.split("/")
            if (
                cand in IMMUTABLE_KERNEL_FILES
                or base_name in IMMUTABLE_BASENAMES
                or _is_in_immutable_package(cand)
                or base_name.startswith(".env")
                or ".raone_snapshots" in parts
                or ".git" in parts
                or "data" in parts
                or cand.startswith("server/")
                or cand.endswith("/registry.json")
                or base_name.endswith(sensitive_exts)
            ):
                return True, f"AUDIT ACCESS DENIED: Reading '{rel}' is blocked by kernel/secret policy."

        return False, ""

    def is_live_mutations_enabled(self) -> bool:
        return os.getenv("ALLOW_LIVE_MUTATIONS", "false").strip().lower() == "true"

    def _sign_approval(
        self,
        mutation_id: str,
        target_file: str,
        base_sha256: str,
        code_sha256: str,
    ) -> str:
        msg = f"{mutation_id}:{target_file}:{base_sha256}:{code_sha256}".encode("utf-8")
        return hmac.new(self._approval_secret, msg, hashlib.sha256).hexdigest()

    def _verify_approval(self, rec: dict[str, Any]) -> bool:
        if rec.get("critic_approved") is not True:
            return False
        mut_id = str(rec.get("mutation_id", ""))
        target_file = str(rec.get("target_file", ""))
        base_sha = str(rec.get("base_sha256", ""))
        code_sha = str(rec.get("code_sha256", ""))
        proposed = str(rec.get("proposed_code", ""))
        sig = str(rec.get("approval_sig", ""))
        if not mut_id or not target_file or not base_sha or not code_sha or not sig:
            return False
        if not hmac.compare_digest(_sha256_text(proposed), code_sha):
            return False
        expected_sig = self._sign_approval(mut_id, target_file, base_sha, code_sha)
        return hmac.compare_digest(sig, expected_sig)

    @staticmethod
    def _atomic_write_text(dest_path: str, content: str) -> None:
        parent = os.path.dirname(os.path.abspath(dest_path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".tmp_raone_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, dest_path)
        except Exception:
            if os.path.exists(tmp_path):
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)
            raise

    def _read_ledger_unlocked(self) -> list[dict[str, Any]]:
        if not os.path.exists(self.ledger_path):
            return []
        try:
            with open(self.ledger_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception as exc:
            quarantine = f"{self.ledger_path}.corrupt.{int(time.time() * 1000)}"
            try:
                os.replace(self.ledger_path, quarantine)
            except OSError:
                quarantine = self.ledger_path
            raise LedgerCorruptError(f"Mutation ledger corrupted; quarantined to '{quarantine}': {exc}") from exc

        if not isinstance(data, list):
            quarantine = f"{self.ledger_path}.corrupt.{int(time.time() * 1000)}"
            try:
                os.replace(self.ledger_path, quarantine)
            except OSError:
                quarantine = self.ledger_path
            raise LedgerCorruptError(f"Mutation ledger invalid root type; quarantined to '{quarantine}'.")
        return data

    def _save_ledger_unlocked(self, records: list[dict[str, Any]]) -> None:
        os.makedirs(self.snapshots_dir, exist_ok=True)
        kept = records[-MAX_LEDGER_RECORDS:]
        dropped = records[:-MAX_LEDGER_RECORDS] if len(records) > MAX_LEDGER_RECORDS else []

        kept_snaps = {
            os.path.realpath(str(s))
            for r in kept
            for s in (r.get("snapshot_path"), r.get("apply_snapshot_path"))
            if s
        }
        for old_rec in dropped:
            for key in ("snapshot_path", "apply_snapshot_path"):
                snap = old_rec.get(key)
                if snap:
                    real_snap = os.path.realpath(str(snap))
                    if real_snap not in kept_snaps and os.path.exists(real_snap):
                        with contextlib.suppress(OSError):
                            os.remove(real_snap)

        self._atomic_write_text(self.ledger_path, json.dumps(kept, indent=2))

    def _load_ledger(self) -> list[dict[str, Any]]:
        with self._ledger_lock():
            return self._read_ledger_unlocked()

    def _save_ledger(self, records: list[dict[str, Any]]) -> None:
        with self._ledger_lock():
            self._save_ledger_unlocked(records)

    def snapshots_count(self) -> int:
        if not os.path.exists(self.snapshots_dir):
            return 0
        return sum(1 for f in os.listdir(self.snapshots_dir) if f.endswith(".bak"))

    @staticmethod
    def _check_python_syntax(code: str, _target_file: str = "") -> tuple[bool, str]:
        try:
            ast.parse(code)
        except SyntaxError as exc:
            return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"

        # Guard Python <3.12 compatibility against backslashes inside f-string expression parts
        for match in re.finditer(r'(?:f|fr|rf)["\']{1,3}([\s\S]*?)["\']{1,3}', code):
            for expr in re.findall(r"\{([^{}]+)\}", match.group(1)):
                if "\\" in expr:
                    return False, "SyntaxError (Python <3.12): backslash detected inside f-string expression."

        return True, ""

    def create_snapshot(self, target_file: str) -> Optional[str]:
        ok, rel, _ = self._normalize_rel(target_file)
        if not ok:
            return None
        contained, real_target, _ = self._resolve_contained_path(rel)
        if not contained:
            return None

        os.makedirs(self.snapshots_dir, exist_ok=True)
        sanitized = re.sub(r"[^a-zA-Z0-9._-]", "_", rel)
        ts = int(time.time() * 1000)
        nonce = secrets.token_hex(4)
        snap_path = os.path.join(self.snapshots_dir, f"{sanitized}.{ts}.{nonce}.bak")
        if os.path.exists(real_target):
            with open(real_target, "r", encoding="utf-8") as src:
                original = src.read()
        else:
            original = NEW_FILE_MARKER
        self._atomic_write_text(snap_path, original)
        return snap_path

    def _reload_modules_for_rel(self, rel: str) -> str:
        if not rel.endswith(".py"):
            return ""
        module_candidates = []
        full_mod = rel[:-3].replace("/", ".")
        module_candidates.append(full_mod)
        if rel.startswith("ra_one_core/"):
            short_mod = rel[len("ra_one_core/") : -3].replace("/", ".")
            module_candidates.append(short_mod)
        else:
            module_candidates.append(f"ra_one_core.{full_mod}")

        importlib.invalidate_caches()
        for mod_name in module_candidates:
            mod = sys.modules.get(mod_name)
            if mod is not None:
                try:
                    importlib.reload(mod)
                except Exception as exc:
                    return f"{mod_name}: {exc}"
        return ""

    def _prepare_stage(self, target_file: str, new_code: str) -> dict[str, Any]:
        locked, lock_reason = self.is_locked_file(target_file)
        if locked:
            return {
                "ok": False,
                "blocked": True,
                "rel": target_file,
                "header": "-- MUTATION BLOCKED --",
                "diff": "",
                "report": lock_reason,
            }

        _, rel, _ = self._normalize_rel(target_file)
        _, real_target, _ = self._resolve_contained_path(rel)

        existing_text = NEW_FILE_MARKER
        existing_lines: list[str] = []
        if os.path.exists(real_target):
            with open(real_target, "r", encoding="utf-8") as handle:
                existing_text = handle.read()
                existing_lines = existing_text.splitlines(keepends=True)

        proposed_lines = new_code.splitlines(keepends=True)
        diff_text = "".join(
            difflib.unified_diff(
                existing_lines,
                proposed_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        header = f"-- MUTATION PIPELINE FOR {rel} --"

        if rel.endswith(".py"):
            syntax_ok, syntax_err = self._check_python_syntax(new_code, rel)
            if not syntax_ok:
                return {
                    "ok": False,
                    "blocked": False,
                    "rel": rel,
                    "header": header,
                    "diff": diff_text,
                    "report": f"SIMULATION FAILED: {syntax_err}",
                }

            os.makedirs(self.snapshots_dir, exist_ok=True)
            fd, shadow_path = tempfile.mkstemp(prefix=".shadow_", suffix=".py", dir=self.snapshots_dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(new_code)
                check = subprocess.run(
                    [sys.executable, "-m", "py_compile", shadow_path],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if check.returncode != 0:
                    return {
                        "ok": False,
                        "blocked": False,
                        "rel": rel,
                        "header": header,
                        "diff": diff_text,
                        "report": f"SIMULATION FAILED:\n{check.stderr}",
                    }
            finally:
                if os.path.exists(shadow_path):
                    os.remove(shadow_path)

        return {
            "ok": True,
            "rel": rel,
            "real_target": real_target,
            "header": header,
            "diff": diff_text or new_code,
            "base_sha256": _sha256_text(existing_text),
        }

    def _finalize_stage(
        self,
        rel: str,
        header: str,
        diff_text: str,
        new_code: str,
        base_sha256: str,
        sandbox_ok: bool,
        exit_code: int,
        traceback_text: str,
    ) -> dict[str, Any]:
        snapshot_path = self.create_snapshot(rel)
        if not sandbox_ok:
            if snapshot_path and os.path.exists(snapshot_path):
                os.remove(snapshot_path)
            return {
                "passed": False,
                "blocked": False,
                "mutation_id": "",
                "header": header,
                "diff": diff_text,
                "snapshot_path": None,
                "report": f"SANDBOX VERIFICATION FAILED (exit {exit_code}):\n{traceback_text}",
            }

        mutation_id = f"mut_{int(time.time() * 1000)}_{secrets.token_hex(3)}"
        code_sha256 = _sha256_text(new_code)
        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            ledger.append(
                {
                    "mutation_id": mutation_id,
                    "target_file": rel,
                    "diff": diff_text,
                    "snapshot_path": snapshot_path,
                    "apply_snapshot_path": None,
                    "proposed_code": new_code,
                    "code_sha256": code_sha256,
                    "base_sha256": base_sha256,
                    "critic_approved": False,
                    "approval_sig": "",
                    "status": "staged",
                    "created_at": time.time(),
                }
            )
            self._save_ledger_unlocked(ledger)

        return {
            "passed": True,
            "blocked": False,
            "mutation_id": mutation_id,
            "code_sha256": code_sha256,
            "header": header,
            "diff": diff_text,
            "snapshot_path": snapshot_path,
            "report": f"STAGED VERIFICATION PASSED ({mutation_id}) for {rel}.",
        }

    def stage_and_verify(
        self,
        target_file: str,
        new_code: str,
        test_code: str = "",
    ) -> dict[str, Any]:
        """Steps 1-4 (sync): Lock check, AST/py_compile shadow check, isolated sandbox run, stage record."""
        prep = self._prepare_stage(target_file, new_code)
        if not prep.get("ok"):
            return {
                "passed": False,
                "blocked": bool(prep.get("blocked")),
                "mutation_id": "",
                "header": str(prep["header"]),
                "diff": str(prep["diff"]),
                "snapshot_path": None,
                "report": str(prep["report"]),
            }

        rel = str(prep["rel"])
        if rel.endswith(".py"):
            combined_test = new_code if not test_code.strip() else f"{new_code}\n\n{test_code}"
            sb_res = run_python_sandbox(combined_test, timeout_seconds=10)
            return self._finalize_stage(
                rel=rel,
                header=str(prep["header"]),
                diff_text=str(prep["diff"]),
                new_code=new_code,
                base_sha256=str(prep["base_sha256"]),
                sandbox_ok=sb_res.success,
                exit_code=sb_res.exit_code,
                traceback_text=sb_res.traceback_text,
            )

        return self._finalize_stage(
            rel=rel,
            header=str(prep["header"]),
            diff_text=str(prep["diff"]),
            new_code=new_code,
            base_sha256=str(prep["base_sha256"]),
            sandbox_ok=True,
            exit_code=0,
            traceback_text="",
        )

    async def stage_and_verify_async(
        self,
        target_file: str,
        new_code: str,
        test_code: str = "",
    ) -> dict[str, Any]:
        """Async non-blocking version of stage_and_verify for event-loop callers."""
        prep = await asyncio.to_thread(self._prepare_stage, target_file, new_code)
        if not prep.get("ok"):
            return {
                "passed": False,
                "blocked": bool(prep.get("blocked")),
                "mutation_id": "",
                "header": str(prep["header"]),
                "diff": str(prep["diff"]),
                "snapshot_path": None,
                "report": str(prep["report"]),
            }

        rel = str(prep["rel"])
        if rel.endswith(".py"):
            combined_test = new_code if not test_code.strip() else f"{new_code}\n\n{test_code}"
            sb_res = await run_python_sandbox_async(combined_test, timeout_seconds=10)
            return await asyncio.to_thread(
                self._finalize_stage,
                rel,
                str(prep["header"]),
                str(prep["diff"]),
                new_code,
                str(prep["base_sha256"]),
                sb_res.success,
                sb_res.exit_code,
                sb_res.traceback_text,
            )

        return await asyncio.to_thread(
            self._finalize_stage,
            rel,
            str(prep["header"]),
            str(prep["diff"]),
            new_code,
            str(prep["base_sha256"]),
            True,
            0,
            "",
        )

    def record_critic_approval(
        self,
        mutation_id: str,
        expected_code_sha256: Optional[str] = None,
    ) -> dict[str, Any]:
        """Cryptographically bind Adversarial Critic approval to a staged mutation + code sha256."""
        if self._ephemeral_secret and self.is_live_mutations_enabled():
            return {
                "ok": False,
                "error": "RA_ONE_APPROVAL_SECRET is required for critic approval signing when ALLOW_LIVE_MUTATIONS=true.",
            }
        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
            if not rec:
                return {"ok": False, "error": f"Mutation '{mutation_id}' not found."}
            if rec.get("status") != "staged":
                return {"ok": False, "error": f"Mutation '{mutation_id}' is '{rec.get('status')}', expected 'staged'."}

            proposed = str(rec.get("proposed_code", ""))
            actual_sha = _sha256_text(proposed)
            stored_sha = str(rec.get("code_sha256", "") or actual_sha)
            if not hmac.compare_digest(actual_sha, stored_sha):
                return {"ok": False, "error": "Staged code hash mismatch; approval denied."}
            if expected_code_sha256 and not hmac.compare_digest(actual_sha, expected_code_sha256):
                return {"ok": False, "error": "Expected code_sha256 does not match staged code."}

            target_file = str(rec.get("target_file", ""))
            base_sha = str(rec.get("base_sha256", ""))
            rec["code_sha256"] = actual_sha
            rec["critic_approved"] = True
            rec["approval_sig"] = self._sign_approval(mutation_id, target_file, base_sha, actual_sha)
            self._save_ledger_unlocked(ledger)
            return {"ok": True, "mutation_id": mutation_id, "code_sha256": actual_sha}

    def apply_mutation(
        self,
        mutation_id: str,
        critic_approved: bool = False,
        expected_code_sha256: Optional[str] = None,
    ) -> dict[str, Any]:
        """Step 5: Verify critic approval + hash binding, take fresh apply-time snapshot, atomic swap + reload."""
        if self._ephemeral_secret and self.is_live_mutations_enabled():
            return {
                "ok": False,
                "error": "RA_ONE_APPROVAL_SECRET is required before applying live mutations.",
            }
        if not critic_approved:
            return {"ok": False, "error": "Critic approval required before applying mutation."}

        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            target_rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
            if not target_rec:
                return {"ok": False, "error": f"Mutation '{mutation_id}' not found."}
            if target_rec.get("status") != "staged":
                return {
                    "ok": False,
                    "error": f"Mutation '{mutation_id}' cannot be applied from state '{target_rec.get('status')}'.",
                }
            if not self._verify_approval(target_rec):
                return {
                    "ok": False,
                    "error": "Staged mutation lacks valid cryptographic Critic approval or failed sha256 verification.",
                }

            proposed_code = str(target_rec.get("proposed_code", ""))
            code_sha = _sha256_text(proposed_code)
            if expected_code_sha256 and not hmac.compare_digest(code_sha, expected_code_sha256):
                return {"ok": False, "error": "Expected code_sha256 mismatch at apply time."}

            rel = str(target_rec.get("target_file", ""))
            locked, reason = self.is_locked_file(rel)
            if locked:
                return {"ok": False, "error": reason}

            contained, real_target, _ = self._resolve_contained_path(rel)
            if not contained:
                return {"ok": False, "error": real_target}

            # Verify target didn't drift underneath staged snapshot, or detect external change
            current_disk = NEW_FILE_MARKER
            if os.path.exists(real_target):
                with open(real_target, "r", encoding="utf-8") as handle:
                    current_disk = handle.read()
            base_sha = str(target_rec.get("base_sha256", ""))
            if base_sha and not hmac.compare_digest(_sha256_text(current_disk), base_sha):
                return {
                    "ok": False,
                    "error": f"Target '{rel}' changed on disk since staging; re-stage required.",
                }

            # Capture fresh apply-time snapshot before atomic replacement
            apply_snap_path = self.create_snapshot(rel)
            target_rec["apply_snapshot_path"] = apply_snap_path

            self._atomic_write_text(real_target, proposed_code)

            if rel.endswith(".py"):
                verify = subprocess.run(
                    [sys.executable, "-m", "py_compile", real_target],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                reload_err = self._reload_modules_for_rel(rel) if verify.returncode == 0 else ""

                if verify.returncode != 0 or reload_err:
                    rollback_snap = apply_snap_path or target_rec.get("snapshot_path")
                    self._restore_from_snapshot(real_target, rollback_snap)
                    self._reload_modules_for_rel(rel)
                    target_rec["status"] = "rolled_back"
                    self._save_ledger_unlocked(ledger)
                    return {
                        "ok": False,
                        "rolled_back": True,
                        "error": f"Post-swap fault triggered automatic rollback: {verify.stderr or reload_err}",
                    }

            target_rec["status"] = "applied"
            self._save_ledger_unlocked(ledger)
            return {
                "ok": True,
                "mutation_id": mutation_id,
                "target_file": rel,
                "code_sha256": code_sha,
                "status": "applied",
            }

    @staticmethod
    def _restore_from_snapshot(abs_target: str, snap_path: Optional[str]) -> bool:
        if not snap_path or not os.path.exists(snap_path):
            return False
        with open(snap_path, "r", encoding="utf-8") as src:
            content = src.read()
        if content == NEW_FILE_MARKER:
            if os.path.exists(abs_target):
                os.remove(abs_target)
            return True
        MutationEngine._atomic_write_text(abs_target, content)
        return True

    def rollback_mutation(self, mutation_id: str) -> dict[str, Any]:
        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
            if not rec:
                return {"ok": False, "error": f"Mutation '{mutation_id}' not found."}
            if rec.get("status") != "applied":
                return {"ok": False, "error": f"Mutation '{mutation_id}' is '{rec.get('status')}', not 'applied'."}

            rel = str(rec.get("target_file", ""))
            ok, norm_rel, err = self._normalize_rel(rel)
            if not ok:
                return {"ok": False, "error": err}
            contained, real_target, _ = self._resolve_contained_path(norm_rel)
            if not contained:
                return {"ok": False, "error": real_target}

            snap_to_restore = rec.get("apply_snapshot_path") or rec.get("snapshot_path")
            restored = self._restore_from_snapshot(real_target, snap_to_restore)
            if not restored:
                return {"ok": False, "error": "Snapshot missing for rollback."}

            self._reload_modules_for_rel(norm_rel)
            rec["status"] = "rolled_back"
            self._save_ledger_unlocked(ledger)
            return {"ok": True, "mutation_id": mutation_id, "target_file": norm_rel, "status": "rolled_back"}

    def rollback_latest(self) -> dict[str, Any]:
        with self._ledger_lock():
            ledger = self._read_ledger_unlocked()
            for rec in reversed(ledger):
                if rec.get("status") == "applied":
                    rel = str(rec.get("target_file", ""))
                    ok, norm_rel, err = self._normalize_rel(rel)
                    if not ok:
                        return {"ok": False, "error": err}
                    contained, real_target, _ = self._resolve_contained_path(norm_rel)
                    if not contained:
                        return {"ok": False, "error": real_target}
                    snap_to_restore = rec.get("apply_snapshot_path") or rec.get("snapshot_path")
                    restored = self._restore_from_snapshot(real_target, snap_to_restore)
                    if restored:
                        self._reload_modules_for_rel(norm_rel)
                        rec["status"] = "rolled_back"
                        self._save_ledger_unlocked(ledger)
                        return {
                            "ok": True,
                            "mutation_id": rec["mutation_id"],
                            "target_file": norm_rel,
                            "status": "rolled_back",
                        }
        return {"ok": False, "error": "No applied mutation snapshot available to roll back."}
