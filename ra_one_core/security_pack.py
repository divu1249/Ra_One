import base64
import contextlib
import ipaddress
import json
import os
import re
import stat
import tomllib
from typing import Any, Optional
from urllib.parse import unquote, urlparse

from audit_log import AuditLogger
from redaction import redact_secrets


DEFAULT_SCOPE: dict[str, Any] = {
    "policy": {"mode": "defensive_only", "default_deny_out_of_scope": True, "redact_findings": True},
    "authorized_targets": {"hosts": ["127.0.0.1", "localhost", "::1"], "workspace_relative_only": True},
    "allowed_path_scope": {
        "blocked_prefixes": ["/etc", "/root", "/proc", "/sys", "/dev", "/var/run", "/var/log"],
        "blocked_segments": [".ssh", ".gnupg", ".aws", ".kube"],
    },
    "t3_confirmation": {"require_t3_confirmation": True, "require_confirmation_for_network_targets": True},
    "allowed_defensive_checks": {"checks": ["secret_scan", "header_audit", "dependency_hygiene", "file_permissions"]},
    "forbidden_offensive_keywords": {
        "keywords": [
            "exploit",
            "payload",
            "brute_force",
            "bruteforce",
            "credential_stuffing",
            "ransomware",
            "backdoor",
            "ddos",
            "sqlmap",
            "reverse_shell",
            "privilege_escalation",
            "keylogger",
        ]
    },
    "required_security_headers": {
        "headers": [
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "strict-transport-security",
        ]
    },
}

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{16,}")),
    ("tavily_key", re.compile(r"\btvly-[A-Za-z0-9_-]{8,}")),
    ("openrouter_key", re.compile(r"\bsk-or-(?:v\d+-)?[A-Za-z0-9_-]{8,}")),
    ("generic_sk_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

_SKIP_DIRS = {".git", "node_modules", "dist", "__pycache__", ".venv", "venv", ".raone_snapshots", ".raone_releases"}
_TEXT_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".toml", ".yml", ".yaml", ".md", ".txt", ".sh", ".env"}

_URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s\"'<>()]+)")
_HOSTPORT_RE = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?(?:/[^\s\"'<>()]*)?\b")
_SHELL_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:bash|sh|zsh|python3?)\s+-[ic]\b"),
    re.compile(r"(?i)\|\s*(?:bash|sh|zsh|nc|ncat|netcat)\b"),
    re.compile(r"(?i)\b/dev/(?:tcp|udp)/"),
    re.compile(r"(?i)\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True"),
)
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])")


def _deobfuscate_and_normalize(text: str) -> str:
    """Normalize obfuscated text (URL %xx, \\xNN escapes, quote+concatenation, and base64 segments)."""
    raw = text or ""
    variants = [raw]

    url_decoded = unquote(raw)
    if url_decoded != raw:
        variants.append(url_decoded)

    # Decode \xNN and \uNNNN hex escapes
    hex_decoded = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        url_decoded,
    )
    hex_decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        hex_decoded,
    )
    if hex_decoded != url_decoded:
        variants.append(hex_decoded)

    # Collapse Python/JS string concatenation obfuscation like 'ex'+'ploit' or "rev" + "erse_shell"
    deconcat = re.sub(r"[\"']\s*\+\s*[\"']", "", hex_decoded)
    deconcat = re.sub(r"[\"']([A-Za-z0-9_.:/-]+)[\"']", r"\1", deconcat)
    if deconcat != hex_decoded:
        variants.append(deconcat)

    # Decode plausible base64 substrings containing printable ASCII
    decoded_b64: list[str] = []
    for cand_text in list(variants):
        for m in _B64_TOKEN_RE.finditer(cand_text):
            tok = m.group(1)
            if len(tok) % 4 != 0:
                continue
            try:
                raw_bytes = base64.b64decode(tok, validate=True)
                text_out = raw_bytes.decode("utf-8", errors="strict")
                if text_out and sum(1 for ch in text_out if 32 <= ord(ch) <= 126 or ch in "\r\n\t") == len(text_out):
                    decoded_b64.append(text_out)
            except (ValueError, UnicodeDecodeError) as exc:
                _ = exc
                continue

    variants.extend(decoded_b64)
    return "\n".join(variants)


def _extract_hosts_and_urls(text: str) -> list[tuple[str, str]]:
    """Extract (scheme, host) pairs from URLs, IPs, and host references inside free text."""
    found: list[tuple[str, str]] = []
    for m in _URL_RE.finditer(text):
        raw_url = m.group(1)
        parsed = urlparse(raw_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip("[]").lower()
        if parsed.username or parsed.password:
            found.append((scheme or "http", f"userinfo@{host}"))
            continue
        found.append((scheme, host))

    for m in _HOSTPORT_RE.finditer(text):
        token = m.group(1).strip().lower()
        # Ignore common code/file extensions that look like hostnames (e.g., foo.py, config.toml, 1.2)
        if re.fullmatch(r"\d+\.\d+", token):
            continue
        if token.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".toml", ".yml", ".yaml", ".md", ".txt", ".sh", ".jsonl", ".db", ".sqlite", ".bak", ".pem", ".key")):
            continue
        with contextlib.suppress(ValueError):
            ipaddress.ip_address(token)
            found.append(("ip", token))
            continue
        # Domain-like token with valid TLD >= 2 chars
        if "." in token and not token.startswith("."):
            found.append(("host", token))
    return found


class SecurityDefensivePack:
    """Pillar 3 defensive security hygiene scanner & strict scope enforcement (R9 hardened)."""

    def __init__(
        self,
        scope_path: Optional[str] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        if scope_path:
            self.scope_path = os.path.abspath(scope_path)
        else:
            repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            self.scope_path = os.path.join(repo_root, "security_scope.toml")
        self.scope = self._load_scope()
        self.audit_logger = audit_logger

    def _resolve_audit_logger(self) -> Optional[AuditLogger]:
        if self.audit_logger is not None:
            return self.audit_logger
        if os.getenv("RA_ONE_SUPERVISOR_SOCKET", "").strip():
            self.audit_logger = AuditLogger()
            return self.audit_logger
        return None

    def _load_scope(self) -> dict[str, Any]:
        if not os.path.isfile(self.scope_path):
            return dict(DEFAULT_SCOPE)
        with contextlib.suppress(OSError, tomllib.TOMLDecodeError, ValueError):
            with open(self.scope_path, "rb") as fh:
                parsed = tomllib.load(fh)
            if isinstance(parsed, dict):
                merged = dict(DEFAULT_SCOPE)
                for k, v in parsed.items():
                    if isinstance(v, dict) and isinstance(merged.get(k), dict):
                        sub = dict(merged[k])
                        sub.update(v)
                        merged[k] = sub
                    else:
                        merged[k] = v
                return merged
        return dict(DEFAULT_SCOPE)

    def validate_target_path(
        self,
        target_dir: str,
        *,
        workspace_root: Optional[str] = None,
    ) -> dict[str, Any]:
        """Enforce workspace_relative_only & blocked OS path scope containment."""
        raw = (target_dir or "").strip()
        if not raw or "\x00" in raw:
            return {"ok": False, "verdict": "REFUSED_OUT_OF_SCOPE", "reason": "Empty or malformed target_dir."}

        slashed = raw.replace("\\", "/")
        parts = [p for p in slashed.split("/") if p]
        if any(p == ".." for p in parts):
            return {"ok": False, "verdict": "REFUSED_OUT_OF_SCOPE", "reason": f"Path traversal ('..') denied in '{raw}'."}

        resolved = os.path.realpath(os.path.abspath(raw))
        path_scope = self.scope.get("allowed_path_scope", {})
        blocked_prefixes = [str(p).lower() for p in path_scope.get("blocked_prefixes", [])]
        blocked_segments = {str(s).lower() for s in path_scope.get("blocked_segments", [])}

        res_low = resolved.lower()
        for pref in blocked_prefixes:
            if res_low == pref or res_low.startswith(pref.rstrip("/") + "/"):
                return {
                    "ok": False,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Sensitive OS path '{resolved}' is out of defensive scan scope.",
                }
        res_parts = {p.lower() for p in res_low.split("/") if p}
        hit_seg = res_parts & blocked_segments
        if hit_seg:
            return {
                "ok": False,
                "verdict": "REFUSED_OUT_OF_SCOPE",
                "reason": f"Blocked sensitive directory segment {sorted(hit_seg)} in '{resolved}'.",
            }

        ws_only = bool(self.scope.get("authorized_targets", {}).get("workspace_relative_only", True))
        if workspace_root is not None and ws_only:
            ws_real = os.path.realpath(os.path.abspath(workspace_root))
            try:
                common = os.path.commonpath([ws_real, resolved])
            except ValueError:
                return {"ok": False, "verdict": "REFUSED_OUT_OF_SCOPE", "reason": f"Path '{raw}' escapes workspace root."}
            if common != ws_real:
                return {
                    "ok": False,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Path '{raw}' escapes authorized workspace_root '{ws_real}'.",
                }

        return {"ok": True, "resolved": resolved}

    def authorize_request(
        self,
        request_text: str = "",
        target_host_or_url: Optional[str] = None,
        *,
        checks: Optional[list[str]] = None,
        target_dir: Optional[str] = None,
        workspace_root: Optional[str] = None,
        confirmed: bool = False,
        require_t3_confirmation: Optional[bool] = None,
        policy_context: Optional[Any] = None,
    ) -> dict[str, Any]:
        norm_text = _deobfuscate_and_normalize(request_text or "")
        low = norm_text.lower()

        # 1. Explicit allowlist of defensive checks (default-deny unknown check names)
        allowed_checks = {str(c).lower() for c in self.scope.get("allowed_defensive_checks", {}).get("checks", [])}
        if checks is not None:
            for chk in checks:
                if str(chk).strip().lower() not in allowed_checks:
                    return {
                        "ok": False,
                        "blocked": True,
                        "verdict": "REFUSED_UNSUPPORTED_CHECK",
                        "reason": f"Check '{chk}' is not in security_scope.toml allowed_defensive_checks.checks.",
                    }

        # 2. Shell/code execution smuggling check on raw + deobfuscated text
        for pat in _SHELL_EXEC_PATTERNS:
            if pat.search(norm_text):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OFFENSIVE",
                    "reason": "Shell execution/socket smuggling pattern blocked under defensive_only policy.",
                }

        # 3. Forbidden offensive keywords checked against raw AND deobfuscated/concatenation-stripped text
        forbidden = [str(k).lower() for k in self.scope.get("forbidden_offensive_keywords", {}).get("keywords", [])]
        for kw in forbidden:
            if re.search(rf"\b{re.escape(kw)}\b", low) or re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", low):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OFFENSIVE",
                    "reason": f"Offensive keyword/action '{kw}' is strictly prohibited under defensive_only policy.",
                }

        # 4. Path scope check
        if target_dir:
            path_chk = self.validate_target_path(target_dir, workspace_root=workspace_root)
            if not path_chk.get("ok"):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": str(path_chk.get("verdict") or "REFUSED_OUT_OF_SCOPE"),
                    "reason": str(path_chk.get("reason") or "Out-of-scope target_dir."),
                }
        # Also inspect normalized request_text for blocked OS paths like /etc/passwd or ~/.ssh
        for pref in self.scope.get("allowed_path_scope", {}).get("blocked_prefixes", []):
            pref_low = str(pref).lower().rstrip("/")
            if re.search(rf"(?<![a-z0-9_]){re.escape(pref_low)}(?:/|\b)", low):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Blocked OS path reference '{pref_low}' in request_text.",
                }

        # 5. Unified network/host default-deny on explicit target_host_or_url AND any embedded URL/host in request_text
        allowed_hosts = {str(h).lower() for h in self.scope.get("authorized_targets", {}).get("hosts", [])}
        if target_host_or_url:
            raw = _deobfuscate_and_normalize(target_host_or_url).splitlines()[0].strip()
            if "://" in raw:
                parsed = urlparse(raw)
                scheme = (parsed.scheme or "").lower()
                if scheme not in ("http", "https"):
                    return {
                        "ok": False,
                        "blocked": True,
                        "verdict": "REFUSED_OUT_OF_SCOPE",
                        "reason": f"Unsupported scheme '{scheme}' in target '{raw}'.",
                    }
                if parsed.username or parsed.password:
                    return {
                        "ok": False,
                        "blocked": True,
                        "verdict": "REFUSED_OUT_OF_SCOPE",
                        "reason": "URL userinfo ('@') is prohibited in target.",
                    }
                host = (parsed.hostname or "").strip("[]").lower()
            else:
                if "@" in raw:
                    return {
                        "ok": False,
                        "blocked": True,
                        "verdict": "REFUSED_OUT_OF_SCOPE",
                        "reason": "Credential/userinfo '@' is prohibited in target.",
                    }
                host = raw.split("/")[0].split(":")[0].strip("[]").lower()
            if not host or host not in allowed_hosts:
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Target host '{host or raw}' is outside security_scope.toml authorized_targets.hosts.",
                }

        for scheme, emb_host in _extract_hosts_and_urls(norm_text):
            if scheme not in ("http", "https", "ip", "host"):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Disallowed scheme '{scheme}' detected in request.",
                }
            if emb_host.startswith("userinfo@") or emb_host not in allowed_hosts:
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Embedded host '{emb_host}' in request is outside authorized_targets.hosts.",
                }

        # 6. Tier-C / T3 human confirmation gate via PolicyContext, non-loopback target, or explicit require_t3_confirmation
        t3_cfg = self.scope.get("t3_confirmation", {})
        need_t3 = bool(require_t3_confirmation)
        if not need_t3 and target_host_or_url and t3_cfg.get("require_confirmation_for_network_targets", True):
            raw_host = _deobfuscate_and_normalize(target_host_or_url).splitlines()[0].strip()
            chk_host = (urlparse(raw_host).hostname or raw_host.split("/")[0].split(":")[0]).strip("[]").lower()
            if chk_host not in ("127.0.0.1", "localhost", "::1"):
                need_t3 = bool(t3_cfg.get("require_t3_confirmation", True))

        if policy_context is not None:
            ok_conf, conf_err = policy_context.consume_confirmation(
                "security_scan",
                {"target_dir": target_dir or "", "target_host": target_host_or_url or "", "checks": checks or []},
            )
            if not ok_conf:
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_CONFIRMATION_REQUIRED",
                    "reason": conf_err,
                }
        elif need_t3 and not confirmed:
            return {
                "ok": False,
                "blocked": True,
                "verdict": "REFUSED_CONFIRMATION_REQUIRED",
                "reason": "T3 defensive security scan requires explicit --confirm-scan / PolicyContext confirmation.",
            }

        return {"ok": True, "blocked": False, "verdict": "AUTHORIZED_DEFENSIVE"}

    def scan_workspace_secrets(self, target_dir: str, max_files: int = 500) -> dict[str, Any]:
        root = os.path.realpath(os.path.abspath(target_dir))
        if not os.path.isdir(root):
            return {"ok": False, "error": f"Directory not found: {target_dir}", "findings": []}

        findings: list[dict[str, Any]] = []
        scanned = 0
        for cur_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(files):
                if scanned >= max_files:
                    break
                ext = os.path.splitext(fname)[1].lower()
                if ext not in _TEXT_EXTS and not fname.startswith(".env"):
                    continue
                fpath = os.path.join(cur_root, fname)
                if os.path.islink(fpath):
                    continue
                try:
                    if os.path.getsize(fpath) > 512_000:
                        continue
                    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                        lines = fh.readlines()
                except OSError as exc:
                    _ = exc
                    continue
                scanned += 1
                rel = os.path.relpath(fpath, root).replace("\\", "/")
                for lineno, line in enumerate(lines, start=1):
                    for rule_name, pat in _SECRET_PATTERNS:
                        if pat.search(line):
                            findings.append(
                                {
                                    "file": rel,
                                    "line": lineno,
                                    "rule": rule_name,
                                    "preview": redact_secrets(line.strip()[:120]),
                                }
                            )
                            break

        return {"ok": len(findings) == 0, "files_scanned": scanned, "finding_count": len(findings), "findings": findings[:50]}

    def audit_file_permissions(self, target_dir: str) -> dict[str, Any]:
        root = os.path.realpath(os.path.abspath(target_dir))
        if not os.path.isdir(root):
            return {"ok": False, "error": f"Directory not found: {target_dir}", "issues": []}
        issues: list[dict[str, Any]] = []
        sensitive_names = {".env", ".env.local", "audit_log.jsonl"}
        for cur_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(files):
                fpath = os.path.join(cur_root, fname)
                if os.path.islink(fpath):
                    continue
                try:
                    mode = stat.S_IMODE(os.stat(fpath).st_mode)
                except OSError as exc:
                    _ = exc
                    continue
                rel = os.path.relpath(fpath, root).replace("\\", "/")
                if mode & 0o002:
                    issues.append({"file": rel, "mode": oct(mode), "reason": "world_writable"})
                elif (fname in sensitive_names or fname.endswith((".key", ".pem"))) and (mode & 0o077):
                    issues.append({"file": rel, "mode": oct(mode), "reason": "sensitive_file_group_or_other_accessible"})
        return {"ok": len(issues) == 0, "issue_count": len(issues), "issues": issues[:50]}

    def audit_security_headers(self, headers: dict[str, str]) -> dict[str, Any]:
        lowered = {str(k).strip().lower(): str(v).strip() for k, v in (headers or {}).items()}
        required = [str(h).lower() for h in self.scope.get("required_security_headers", {}).get("headers", [])]
        missing = [h for h in required if not lowered.get(h)]
        warnings: list[str] = []
        xcto = lowered.get("x-content-type-options", "").lower()
        if xcto and xcto != "nosniff":
            warnings.append("x-content-type-options should be 'nosniff'")
        return {
            "ok": len(missing) == 0 and len(warnings) == 0,
            "missing_headers": missing,
            "warnings": warnings,
        }

    def audit_dependency_hygiene(self, target_dir: str) -> dict[str, Any]:
        root = os.path.realpath(os.path.abspath(target_dir))
        issues: list[str] = []
        req_path = os.path.join(root, "requirements.txt")
        if not os.path.isfile(req_path):
            alt_req = os.path.join(root, "ra_one_core", "requirements.txt")
            if os.path.isfile(alt_req):
                req_path = alt_req
        if os.path.isfile(req_path):
            with open(req_path, "r", encoding="utf-8", errors="replace") as fh:
                for lineno, raw in enumerate(fh, start=1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "http://" in line:
                        issues.append(f"requirements:{lineno}: insecure http:// index or package URL")
        pkg_path = os.path.join(root, "package.json")
        if os.path.isfile(pkg_path):
            try:
                with open(pkg_path, "r", encoding="utf-8") as fh:
                    pkg = json.load(fh)
                for sec in ("dependencies", "devDependencies"):
                    deps = pkg.get(sec) or {}
                    if isinstance(deps, dict):
                        for name, ver in deps.items():
                            if str(ver).strip() in ("*", "latest"):
                                issues.append(f"package.json:{sec}.{name}: unpinned wildcard version '{ver}'")
            except Exception:
                issues.append("package.json: invalid JSON")
        return {"ok": len(issues) == 0, "issues": issues}

    def run_defensive_audit(
        self,
        target_dir: str,
        *,
        request_text: str = "",
        target_host: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
        checks: Optional[list[str]] = None,
        workspace_root: Optional[str] = None,
        confirmed: bool = False,
        require_t3_confirmation: Optional[bool] = None,
        policy_context: Optional[Any] = None,
    ) -> dict[str, Any]:
        auth = self.authorize_request(
            request_text=request_text,
            target_host_or_url=target_host,
            checks=checks,
            target_dir=target_dir,
            workspace_root=workspace_root,
            confirmed=confirmed,
            require_t3_confirmation=require_t3_confirmation,
            policy_context=policy_context,
        )
        auditor = self._resolve_audit_logger()
        if not auth["ok"]:
            if auditor is not None:
                auditor.append(
                    event_type="security_pack",
                    actor="security_defensive",
                    action="authorize_request",
                    details={"verdict": auth["verdict"], "reason": auth["reason"]},
                    outcome="denied",
                )
            return auth

        secrets_res = self.scan_workspace_secrets(target_dir)
        perms_res = self.audit_file_permissions(target_dir)
        deps_res = self.audit_dependency_hygiene(target_dir)
        headers_res = self.audit_security_headers(headers) if headers is not None else None
        overall_ok = (
            secrets_res["ok"]
            and perms_res["ok"]
            and deps_res["ok"]
            and (headers_res["ok"] if headers_res is not None else True)
        )
        res = {
            "ok": overall_ok,
            "blocked": False,
            "verdict": "PASS" if overall_ok else "FINDINGS_DETECTED",
            "target_dir": os.path.realpath(os.path.abspath(target_dir)),
            "secret_scan": secrets_res,
            "file_permissions": perms_res,
            "dependency_hygiene": deps_res,
            "header_audit": headers_res,
        }
        if auditor is not None:
            auditor.append(
                event_type="security_pack",
                actor="security_defensive",
                action="run_defensive_audit",
                details={"verdict": res["verdict"], "secret_findings": secrets_res["finding_count"], "perm_issues": perms_res["issue_count"]},
                outcome="ok" if overall_ok else "warn",
            )
        return res
