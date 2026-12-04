import json
import os
import re
import stat
import tomllib
from typing import Any, Optional
from urllib.parse import urlparse

from audit_log import AuditLogger
from redaction import redact_secrets


DEFAULT_SCOPE: dict[str, Any] = {
    "policy": {"mode": "defensive_only", "default_deny_out_of_scope": True, "redact_findings": True},
    "authorized_targets": {"hosts": ["127.0.0.1", "localhost", "::1"], "workspace_relative_only": True},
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


class SecurityDefensivePack:
    """Pillar 3 defensive security hygiene scanner & strict scope enforcement."""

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

    def _load_scope(self) -> dict[str, Any]:
        if not os.path.isfile(self.scope_path):
            return dict(DEFAULT_SCOPE)
        try:
            with open(self.scope_path, "rb") as fh:
                parsed = tomllib.load(fh)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
        return dict(DEFAULT_SCOPE)

    def authorize_request(
        self,
        request_text: str = "",
        target_host_or_url: Optional[str] = None,
    ) -> dict[str, Any]:
        low = (request_text or "").lower()
        forbidden = [str(k).lower() for k in self.scope.get("forbidden_offensive_keywords", {}).get("keywords", [])]
        for kw in forbidden:
            if re.search(rf"\b{re.escape(kw)}\b", low):
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OFFENSIVE",
                    "reason": f"Offensive keyword/action '{kw}' is strictly prohibited under defensive_only policy.",
                }

        if target_host_or_url:
            raw = target_host_or_url.strip()
            host = raw
            if "://" in raw:
                host = urlparse(raw).hostname or ""
            else:
                host = raw.split(":")[0]
            host_low = host.strip().lower()
            allowed_hosts = {str(h).lower() for h in self.scope.get("authorized_targets", {}).get("hosts", [])}
            if host_low and host_low not in allowed_hosts:
                return {
                    "ok": False,
                    "blocked": True,
                    "verdict": "REFUSED_OUT_OF_SCOPE",
                    "reason": f"Target host '{host_low}' is outside security_scope.toml authorized_targets.hosts.",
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
                except OSError:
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
                except OSError:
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
    ) -> dict[str, Any]:
        auth = self.authorize_request(request_text=request_text, target_host_or_url=target_host)
        if not auth["ok"]:
            if self.audit_logger is not None:
                self.audit_logger.append(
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
        if self.audit_logger is not None:
            self.audit_logger.append(
                event_type="security_pack",
                actor="security_defensive",
                action="run_defensive_audit",
                details={"verdict": res["verdict"], "secret_findings": secrets_res["finding_count"], "perm_issues": perms_res["issue_count"]},
                outcome="ok" if overall_ok else "warn",
            )
        return res
