import ast
import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from audit_log import AuditLogger, GENESIS_HASH, default_tier_b_auditor
from hardware_watchdog import ActuatorController, HardwareWatchdog, cut_actuators
from redaction import redact_secrets
from sandbox import RemoteSandboxBackend, SandboxResult


class SupervisorSecurityError(RuntimeError):
    """Raised when strict supervisor security requirements are not satisfied."""


def default_lease_seconds() -> float:
    """Derive safe default lease >= hydra_deadline + sandbox_timeout + 15s margin (D4)."""
    try:
        hydra_s = float(os.getenv("HYDRA_DEADLINE_SECONDS", "45"))
    except ValueError:
        hydra_s = 45.0
    try:
        sb_s = float(os.getenv("SANDBOX_TIMEOUT_SECONDS", "10"))
    except ValueError:
        sb_s = 10.0
    return max(20.0, hydra_s + sb_s + 15.0)


def compute_tree_sha256(root_dir: str) -> str:
    """Compute deterministic SHA-256 digest over all regular files in a candidate/release directory."""
    root_real = os.path.realpath(os.path.abspath(root_dir))
    h = hashlib.sha256()
    ignore_dirs = {".git", "__pycache__", ".raone_snapshots", ".raone_releases", "data", "node_modules"}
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
                _ = exc
                continue
            h.update(b"\x00")
    return h.hexdigest()


def _atomic_write_json(path: str, data: dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(3)}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


@dataclass
class SupervisorConfig:
    state_dir: str = "data/supervisor"
    kill_sentinel_path: Optional[str] = None
    lease_seconds: float = field(default_factory=default_lease_seconds)
    stall_seconds: float = 0.0  # Optional progress-stall cutoff if seq doesn't advance
    poll_interval_seconds: float = 0.25
    max_budget_usd: float = 0.0  # 0 = disabled
    max_wall_seconds: float = 0.0  # 0 = disabled
    max_health_failures: int = 3
    supervisor_secret: Optional[bytes] = None
    require_secret: Optional[bool] = None
    max_command_age_seconds: float = 300.0
    max_future_skew_seconds: float = 30.0
    candidates_root: str = ""
    promotion_config_path: str = ""
    promotion_test_code: str = ""
    promotion_canary_code: str = ""
    promotion_post_flip_code: str = ""
    promotion_sandbox_url: str = ""
    promotion_sandbox_secret: str = ""
    promotion_secret: Optional[bytes] = None
    promotion_health_fn: Optional[Callable[[str], bool]] = None
    require_promotion_approval: bool = True
    agent_uid: Optional[int] = None

    def resolved_sentinel_path(self) -> str:
        if self.kill_sentinel_path:
            return self.kill_sentinel_path
        env_path = os.getenv("RA_ONE_KILL_SENTINEL", "").strip()
        if env_path:
            return env_path
        return os.path.join(self.state_dir, "KILL")

    def heartbeat_path(self) -> str:
        return os.path.join(self.state_dir, "heartbeat.json")

    def kill_cmd_path(self) -> str:
        return os.path.join(self.state_dir, "kill.cmd.json")

    def reset_cmd_path(self) -> str:
        return os.path.join(self.state_dir, "reset.cmd.json")

    def status_path(self) -> str:
        return os.path.join(self.state_dir, "supervisor_status.json")

    def events_log_path(self) -> str:
        return os.path.join(self.state_dir, "supervisor_events.jsonl")

    def nonces_path(self) -> str:
        return os.path.join(self.state_dir, "used_nonces.json")

    def promotion_nonces_path(self) -> str:
        return os.path.join(self.state_dir, "used_promotion_nonces.json")

    def workers_path(self) -> str:
        return os.path.join(self.state_dir, "registered_workers.json")

    def audit_chain_path(self) -> str:
        return os.path.join(self.state_dir, "audit_chain.jsonl")

    def audit_anchors_path(self) -> str:
        return os.path.join(self.state_dir, "audit_anchors.json")

    def kill_latch_path(self) -> str:
        return os.path.join(self.state_dir, "kill_latch.json")


def resolve_supervisor_secret(explicit: Optional[bytes] = None, require_configured: Optional[bool] = None) -> bytes:
    if explicit is not None:
        return explicit
    raw = os.getenv("RA_ONE_SUPERVISOR_SECRET", "").strip()
    if raw:
        return hashlib.sha256(f"raone-sup-v1:{raw}".encode("utf-8")).digest()
    fallback = os.getenv("RA_ONE_APPROVAL_SECRET", "").strip()
    if fallback:
        return hashlib.sha256(f"raone-sup-fallback:{fallback}".encode("utf-8")).digest()

    must_require = (
        require_configured
        if require_configured is not None
        else os.getenv("RA_ONE_SUPERVISOR_REQUIRED", "true").strip().lower() == "true"
    )
    if must_require:
        raise SupervisorSecurityError(
            "RA_ONE_SUPERVISOR_REQUIRED=true requires RA_ONE_SUPERVISOR_SECRET or RA_ONE_APPROVAL_SECRET to be set."
        )
    return hashlib.sha256(b"raone-local-supervisor-dev").digest()


def resolve_promotion_secret(explicit: Optional[bytes] = None, require_configured: Optional[bool] = None) -> bytes:
    """Resolve dedicated HMAC key for Tier-B promotion approval tokens (never held by agent container)."""
    if explicit is not None:
        return explicit
    raw = os.getenv("RA_ONE_PROMOTION_SECRET", "").strip()
    if raw:
        return hashlib.sha256(f"raone-promote-v1:{raw}".encode("utf-8")).digest()
    fallback = os.getenv("RA_ONE_SUPERVISOR_SECRET", "").strip()
    if fallback:
        return hashlib.sha256(f"raone-tier-b-promote-v1:{fallback}".encode("utf-8")).digest()

    must_require = (
        require_configured
        if require_configured is not None
        else os.getenv("RA_ONE_SUPERVISOR_REQUIRED", "true").strip().lower() == "true"
    )
    if must_require:
        raise SupervisorSecurityError(
            "RA_ONE_PROMOTION_SECRET or RA_ONE_SUPERVISOR_SECRET is required for Tier-B promotion approval tokens."
        )
    return hashlib.sha256(b"raone-local-promote-dev").digest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + pad).encode("ascii"))


def create_promotion_approval_token(
    mutation_id: str,
    target_file: str,
    candidate_sha256: str,
    *,
    ttl_seconds: float = 300.0,
    secret: Optional[bytes] = None,
    require_secret: Optional[bool] = None,
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Mint an HMAC-signed, expiring, single-use Tier-B promotion approval token bound to candidate hash & target."""
    mid = (mutation_id or "").strip()
    norm_target = (target_file or "").replace("\\", "/").lstrip("./").strip()
    cand_sha = (candidate_sha256 or "").strip().lower()
    if not mid or not norm_target or len(cand_sha) != 64:
        raise ValueError("mutation_id, target_file, and 64-char candidate_sha256 are required.")

    sec = resolve_promotion_secret(secret, require_configured=require_secret)
    cur = time.time() if now is None else float(now)
    exp = cur + float(ttl_seconds)
    nonce = secrets.token_hex(16)
    payload = {
        "v": 1,
        "mutation_id": mid,
        "target_file": norm_target,
        "candidate_sha256": cand_sha,
        "iat": round(cur, 3),
        "exp": round(exp, 3),
        "nonce": nonce,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(sec, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return {
        "ok": True,
        "mutation_id": mid,
        "target_file": norm_target,
        "candidate_sha256": cand_sha,
        "issued_at": payload["iat"],
        "expires_at": payload["exp"],
        "nonce": nonce,
        "approval_token": f"{payload_b64}.{sig}",
    }


def verify_promotion_approval_token(
    token: str,
    *,
    expected_mutation_id: str,
    expected_target_file: str,
    expected_candidate_sha256: str,
    secret: bytes,
    nonce_store_path: Optional[str] = None,
    consume_nonce: bool = True,
    max_future_skew_seconds: float = 30.0,
    now: Optional[float] = None,
) -> tuple[bool, str]:
    raw = (token or "").strip()
    if not raw or "." not in raw:
        return False, "Missing or malformed operator promotion approval token."
    payload_b64, sig = raw.rsplit(".", 1)
    if not payload_b64 or not sig:
        return False, "Malformed promotion approval token structure."
    expected_sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.strip(), expected_sig):
        return False, "Promotion approval token signature verification failed."
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return False, "Promotion approval token payload decode failed."
    if not isinstance(payload, dict) or payload.get("v") != 1:
        return False, "Unsupported promotion approval token version."

    tok_mid = str(payload.get("mutation_id") or "").strip()
    tok_target = str(payload.get("target_file") or "").replace("\\", "/").lstrip("./").strip()
    tok_sha = str(payload.get("candidate_sha256") or "").strip().lower()
    nonce = str(payload.get("nonce") or "").strip()
    if len(nonce) < 16:
        return False, "Promotion approval token missing valid nonce."

    norm_expected_target = (expected_target_file or "").replace("\\", "/").lstrip("./").strip()
    if not tok_mid or tok_mid != (expected_mutation_id or "").strip():
        return False, "Promotion approval token mutation_id mismatch."
    if tok_target != norm_expected_target:
        return False, "Promotion approval token target_file mismatch."
    if not hmac.compare_digest(tok_sha, (expected_candidate_sha256 or "").strip().lower()):
        return False, "Promotion approval token candidate_sha256 mismatch."

    try:
        iat = float(payload.get("iat", 0.0))
        exp = float(payload.get("exp", 0.0))
    except (TypeError, ValueError):
        return False, "Promotion approval token timestamps invalid."

    cur = time.time() if now is None else float(now)
    if (iat - cur) > float(max_future_skew_seconds):
        return False, "Promotion approval token issued in the future."
    if cur > exp:
        return False, "Promotion approval token has expired."

    if nonce_store_path:
        used = _load_nonces(nonce_store_path)
        if nonce in used:
            return False, "Promotion approval token has already been used (replay rejected)."
        if consume_nonce:
            max_window = max(300.0, exp - iat + 60.0)
            _record_nonce(nonce_store_path, nonce, iat, max_age_seconds=max_window, now=cur)

    return True, ""


def sign_supervisor_command(command: str, reason: str, ts: float, secret: bytes, nonce: str = "") -> str:
    msg = f"{command}:{reason}:{ts:.3f}:{nonce}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def write_signed_kill_command(
    state_dir: str = "data/supervisor",
    reason: str = "manual_kill",
    secret: Optional[bytes] = None,
    require_secret: Optional[bool] = None,
) -> str:
    sec = resolve_supervisor_secret(secret, require_configured=require_secret)
    ts = time.time()
    nonce = secrets.token_hex(12)
    cmd_path = os.path.join(state_dir, "kill.cmd.json")
    sig = sign_supervisor_command("KILL", reason, ts, sec, nonce=nonce)
    _atomic_write_json(cmd_path, {"command": "KILL", "reason": reason, "ts": ts, "nonce": nonce, "sig": sig})
    return cmd_path


def create_signed_reset_payload(
    reason: str = "manual_reset",
    secret: Optional[bytes] = None,
    require_secret: Optional[bool] = None,
) -> dict[str, Any]:
    sec = resolve_supervisor_secret(secret, require_configured=require_secret)
    ts = time.time()
    nonce = secrets.token_hex(12)
    sig = sign_supervisor_command("RESET", reason, ts, sec, nonce=nonce)
    return {"command": "RESET", "reason": reason, "ts": ts, "nonce": nonce, "sig": sig}


def write_signed_reset_command(
    state_dir: str = "data/supervisor",
    reason: str = "manual_reset",
    secret: Optional[bytes] = None,
    require_secret: Optional[bool] = None,
) -> str:
    payload = create_signed_reset_payload(reason=reason, secret=secret, require_secret=require_secret)
    cmd_path = os.path.join(state_dir, "reset.cmd.json")
    _atomic_write_json(cmd_path, payload)
    return cmd_path


def _load_nonces(path: str) -> dict[str, float]:
    if not os.path.isfile(path):
        return {}
    with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k): float(v) for k, v in data.items()}
    return {}


def _record_nonce(path: str, nonce: str, ts: float, max_age_seconds: float, now: float) -> None:
    nonces = _load_nonces(path)
    cutoff = now - max(60.0, float(max_age_seconds) + 60.0)
    pruned = {k: v for k, v in nonces.items() if v >= cutoff}
    pruned[nonce] = ts
    _atomic_write_json(path, pruned)


def verify_signed_command(
    payload: dict[str, Any],
    expected_command: str,
    secret: bytes,
    *,
    max_age_seconds: float = 300.0,
    max_future_skew_seconds: float = 30.0,
    nonce_store_path: Optional[str] = None,
    consume_nonce: bool = False,
    now: Optional[float] = None,
) -> bool:
    if not isinstance(payload, dict):
        return False
    cmd = str(payload.get("command", ""))
    reason = str(payload.get("reason", ""))
    sig = str(payload.get("sig", ""))
    nonce = str(payload.get("nonce", "") or "").strip()
    if len(nonce) < 8:
        return False
    try:
        ts = float(payload.get("ts", 0.0))
    except (TypeError, ValueError):
        return False
    if cmd != expected_command or not sig:
        return False

    cur = time.time() if now is None else float(now)
    if (cur - ts) > float(max_age_seconds) or (ts - cur) > float(max_future_skew_seconds):
        return False

    expected = sign_supervisor_command(cmd, reason, ts, secret, nonce=nonce)
    if not hmac.compare_digest(sig, expected):
        return False

    if nonce_store_path:
        used = _load_nonces(nonce_store_path)
        if nonce in used:
            return False
        if consume_nonce:
            _record_nonce(nonce_store_path, nonce, ts, max_age_seconds=max_age_seconds, now=cur)

    return True


def write_heartbeat(
    state_dir: str = "data/supervisor",
    run_id: str = "",
    cost_usd: float = 0.0,
    tokens_used: int = 0,
    pid: Optional[int] = None,
    seq: int = 0,
    step: str = "",
    extra: Optional[dict[str, Any]] = None,
) -> None:
    path = os.path.join(state_dir, "heartbeat.json")
    payload: dict[str, Any] = {
        "ts": time.time(),
        "pid": pid if pid is not None else os.getpid(),
        "run_id": run_id,
        "seq": int(seq),
        "step": str(step),
        "cost_usd": float(cost_usd),
        "tokens_used": int(tokens_used),
    }
    if extra:
        for key, val in extra.items():
            if key not in payload:
                payload[key] = val
    _atomic_write_json(path, payload)


class ReleaseManager:
    """Manages immutable release directories, `current` symlink, `last_known_good`, and auto-revert."""

    def __init__(self, releases_root: str = ".raone_releases") -> None:
        self.releases_root = os.path.realpath(os.path.abspath(releases_root))
        self.current_link = os.path.join(self.releases_root, "current")
        self.lkg_link = os.path.join(self.releases_root, "last_known_good")
        self.forensics_dir = os.path.join(self.releases_root, "forensics")
        os.makedirs(self.releases_root, exist_ok=True)

    @staticmethod
    def _atomic_symlink(target: str, link_path: str) -> None:
        tmp_link = f"{link_path}.tmp.{os.getpid()}.{secrets.token_hex(3)}"
        os.symlink(target, tmp_link)
        os.replace(tmp_link, link_path)

    def register_baseline(self, source_dir: str, release_name: str = "baseline") -> str:
        rel_dir = os.path.join(self.releases_root, release_name)
        if not os.path.exists(rel_dir):
            shutil.copytree(
                source_dir,
                rel_dir,
                ignore=shutil.ignore_patterns(".git", ".raone_releases", ".raone_snapshots", ".raone_candidates", "data", "__pycache__", "node_modules"),
            )
        self._atomic_symlink(rel_dir, self.current_link)
        self._atomic_symlink(rel_dir, self.lkg_link)
        return rel_dir

    def current_release(self) -> Optional[str]:
        if os.path.islink(self.current_link):
            return os.path.realpath(self.current_link)
        return None

    def last_known_good_release(self) -> Optional[str]:
        if os.path.islink(self.lkg_link):
            return os.path.realpath(self.lkg_link)
        return None

    def promote_release(
        self,
        candidate_dir: str,
        health_check_fn: Callable[[str], bool],
    ) -> dict[str, Any]:
        """Supervisor-only Tier-B symlink promotion with automatic rollback on post-flip health failure."""
        cand_real = os.path.realpath(os.path.abspath(candidate_dir))
        if not os.path.isdir(cand_real):
            return {"ok": False, "reverted": False, "error": f"Candidate directory '{candidate_dir}' does not exist."}

        prev_current = self.current_release()
        prev_lkg = self.last_known_good_release() or prev_current
        if prev_lkg and not os.path.exists(self.lkg_link):
            self._atomic_symlink(prev_lkg, self.lkg_link)

        self._atomic_symlink(cand_real, self.current_link)

        healthy = False
        err_detail = ""
        try:
            healthy = bool(health_check_fn(self.current_link))
        except Exception as exc:
            healthy = False
            err_detail = str(exc)

        if not healthy:
            if prev_lkg and os.path.isdir(prev_lkg):
                self._atomic_symlink(prev_lkg, self.current_link)
            return {
                "ok": False,
                "reverted": True,
                "active_release": self.current_release(),
                "error": err_detail or "Post-promotion health check failed; automatically reverted to last_known_good.",
            }

        self._atomic_symlink(cand_real, self.lkg_link)
        return {
            "ok": True,
            "reverted": False,
            "active_release": cand_real,
            "last_known_good": cand_real,
        }

    def rollback_to_last_known_good(self, quarantine_tainted: bool = True) -> dict[str, Any]:
        lkg = self.last_known_good_release()
        cur = self.current_release()
        if not lkg or not os.path.isdir(lkg):
            return {"ok": False, "error": "No last_known_good release available."}

        forensic_dest = None
        if quarantine_tainted and cur and cur != lkg and os.path.isdir(cur):
            os.makedirs(self.forensics_dir, exist_ok=True)
            forensic_dest = os.path.join(self.forensics_dir, f"tainted_{int(time.time() * 1000)}_{os.path.basename(cur)}")
            shutil.move(cur, forensic_dest)

        self._atomic_symlink(lkg, self.current_link)
        return {"ok": True, "active_release": lkg, "forensics_path": forensic_dest}


class Supervisor:
    """External supervisor enforcing kill sentinel, anti-replay signed commands, lease/progress, budgets, audit HMAC & Tier-B promotion."""

    def __init__(
        self,
        config: Optional[SupervisorConfig] = None,
        release_manager: Optional[ReleaseManager] = None,
        actuator_controller: Optional[ActuatorController] = None,
        watchdog: Optional[HardwareWatchdog] = None,
        container_stop_fn: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.config = config or SupervisorConfig()
        os.makedirs(self.config.state_dir, exist_ok=True)
        self._secret = resolve_supervisor_secret(
            self.config.supervisor_secret,
            require_configured=self.config.require_secret,
        )
        if self.config.promotion_secret is not None:
            self._promotion_secret = self.config.promotion_secret
        elif os.getenv("RA_ONE_PROMOTION_SECRET", "").strip():
            self._promotion_secret = resolve_promotion_secret(require_configured=self.config.require_secret)
        elif self.config.supervisor_secret is not None:
            self._promotion_secret = hashlib.sha256(b"raone-tier-b-promote-v1:" + self.config.supervisor_secret).digest()
        else:
            self._promotion_secret = resolve_promotion_secret(require_configured=self.config.require_secret)
        self._audit_key = hashlib.sha256(b"raone-audit-hmac-v1:" + self._secret).digest()
        self.audit_logger = AuditLogger(self.config.audit_chain_path(), hmac_key=self._audit_key)
        self.release_manager = release_manager
        self.actuators = actuator_controller
        self.watchdog = watchdog
        self.container_stop_fn = container_stop_fn
        self.health_failures = 0
        self._last_progress_seq: Optional[int] = None
        self._last_progress_ts: float = time.time()
        self._lock = threading.Lock()
        raw_agent_uid = os.getenv("RA_ONE_AGENT_UID", "").strip()
        if self.config.agent_uid is not None:
            self._agent_uid: Optional[int] = int(self.config.agent_uid)
        elif raw_agent_uid.isdigit():
            self._agent_uid = int(raw_agent_uid)
        else:
            self._agent_uid = None
        self._registered_workers: dict[int, dict[str, Any]] = self._load_workers()
        self._supervisor_owned_pgids: set[int] = set()
        self._gateway_usage: dict[str, dict[str, Any]] = {}
        self._run_usage: dict[str, dict[str, Any]] = {}

    def record_gateway_usage(
        self,
        *,
        run_id: str = "",
        cost_usd: float = 0.0,
        tokens_used: int = 0,
        provider: str = "",
        model: str = "",
    ) -> dict[str, Any]:
        key = str(run_id or "__global__")
        clean_cost = max(0.0, float(cost_usd))
        clean_tokens = max(0, int(tokens_used))
        with self._lock:
            cur = self._gateway_usage.get(key, {"cost_usd": 0.0, "tokens_used": 0, "provider": "", "model": "", "ts": 0.0})
            updated = {
                "cost_usd": max(float(cur.get("cost_usd", 0.0)), clean_cost),
                "tokens_used": max(int(cur.get("tokens_used", 0)), clean_tokens),
                "provider": provider or str(cur.get("provider", "")),
                "model": model or str(cur.get("model", "")),
                "ts": time.time(),
            }
            self._gateway_usage[key] = updated
            return dict(updated)

    def _load_workers(self) -> dict[int, dict[str, Any]]:
        path = self.config.workers_path()
        if not os.path.isfile(path):
            return {}
        with contextlib.suppress(OSError, json.JSONDecodeError, TypeError, ValueError):
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                return {int(k): v for k, v in raw.items() if str(k).isdigit() and isinstance(v, dict)}
        return {}

    def _save_workers_unlocked(self) -> None:
        _atomic_write_json(self.config.workers_path(), {str(k): v for k, v in self._registered_workers.items()})

    def register_worker(
        self,
        pid: int,
        pgid: Optional[int] = None,
        run_id: str = "",
        peer_uid: Optional[int] = None,
        supervisor_owned_pgid: bool = False,
    ) -> bool:
        if pid <= 1 or pid == os.getpid() or pid == os.getppid():
            return False
        resolved_pgid: Optional[int] = None
        if supervisor_owned_pgid and pgid is not None and pgid > 1 and pgid != os.getpgrp():
            resolved_pgid = int(pgid)
            self._supervisor_owned_pgids.add(resolved_pgid)
        with self._lock:
            self._registered_workers[int(pid)] = {
                "pid": int(pid),
                "pgid": resolved_pgid,
                "uid": int(peer_uid) if peer_uid is not None else None,
                "run_id": str(run_id or ""),
                "ts": time.time(),
            }
            self._save_workers_unlocked()
        return True

    @staticmethod
    def _read_proc_table() -> dict[int, tuple[int, int, int]]:
        """Return {pid: (ppid, ruid, euid)} from Linux /proc; empty dict if unavailable."""
        table: dict[int, tuple[int, int, int]] = {}
        if os.name != "posix" or not os.path.isdir("/proc"):
            return table
        try:
            entries = os.listdir("/proc")
        except OSError:
            return table
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            try:
                with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
            except OSError as exc:
                _ = exc
                continue
            ppid = 0
            ruid = -1
            euid = -1
            for line in raw.splitlines():
                if line.startswith("PPid:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        ppid = int(parts[1])
                elif line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
                        ruid = int(parts[1])
                        euid = int(parts[2])
            if pid > 0:
                table[pid] = (ppid, ruid, euid)
        return table

    def _protected_pids(self, proc_table: dict[int, tuple[int, int, int]]) -> set[int]:
        my_pid = os.getpid()
        protected: set[int] = {0, 1, my_pid, os.getppid()}
        cur = my_pid
        seen: set[int] = set()
        while cur in proc_table and cur not in seen:
            seen.add(cur)
            protected.add(cur)
            parent = proc_table[cur][0]
            if parent <= 1:
                protected.add(parent)
                break
            cur = parent
        return protected

    def _collect_kill_targets(self) -> list[int]:
        """Derive kill PIDs strictly from /proc (agent UID + descendants) and SO_PEERCRED peer PIDs."""
        proc_table = self._read_proc_table()
        protected = self._protected_pids(proc_table)
        with self._lock:
            workers = list(self._registered_workers.values())

        targets: set[int] = set()
        seed_pids: set[int] = set()
        target_uids: set[int] = set()
        my_euid = os.geteuid() if os.name == "posix" else -1
        if self._agent_uid is not None and self._agent_uid != my_euid:
            target_uids.add(self._agent_uid)

        for w in workers:
            pid = int(w.get("pid", 0))
            if pid > 1 and pid not in protected:
                targets.add(pid)
                seed_pids.add(pid)
            w_uid = w.get("uid")
            if isinstance(w_uid, int) and w_uid != my_euid and w_uid >= 0:
                target_uids.add(w_uid)

        if proc_table:
            if target_uids:
                for pid, (_ppid, ruid, euid) in proc_table.items():
                    if pid in protected:
                        continue
                    if ruid in target_uids or euid in target_uids:
                        targets.add(pid)
                        seed_pids.add(pid)

            # BFS descendants of registered peer PIDs so forked children in any session/PGID are killed
            children_map: dict[int, list[int]] = {}
            for pid, (ppid, _ruid, _euid) in proc_table.items():
                if pid not in protected:
                    children_map.setdefault(ppid, []).append(pid)
            queue = list(seed_pids)
            while queue:
                cur = queue.pop(0)
                for child_pid in children_map.get(cur, ()):
                    if child_pid not in protected and child_pid not in targets:
                        targets.add(child_pid)
                        queue.append(child_pid)

        return sorted(targets)

    def is_kill_latched(self) -> Optional[dict[str, Any]]:
        path = self.config.kill_latch_path()
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and data.get("killed"):
                return data
        except Exception:
            return {"killed": True, "reason": "kill_latch_corrupt", "reset_required": True}
        return None

    def set_kill_latch(self, reason: str, killed_pids: Optional[list[int]] = None) -> None:
        _atomic_write_json(
            self.config.kill_latch_path(),
            {
                "killed": True,
                "reset_required": True,
                "reason": reason,
                "killed_pids": list(killed_pids or []),
                "ts": time.time(),
            },
        )

    def clear_kill_latch(self, reset_reason: str = "manual_reset") -> dict[str, Any]:
        for path in (
            self.config.kill_latch_path(),
            self.config.resolved_sentinel_path(),
            self.config.kill_cmd_path(),
            self.config.heartbeat_path(),
        ):
            if os.path.exists(path):
                with contextlib.suppress(OSError):
                    os.remove(path)
        with self._lock:
            self._registered_workers = {}
            self._save_workers_unlocked()
            self._gateway_usage = {}
            self._run_usage = {}
            self._last_progress_seq = None
            self._last_progress_ts = time.time()

        rollback_res = (
            self.release_manager.rollback_to_last_known_good(quarantine_tainted=True)
            if self.release_manager is not None and self.release_manager.last_known_good_release()
            else None
        )
        status_payload = {
            "killed": False,
            "reset_required": False,
            "reason": reset_reason,
            "reset": rollback_res,
            "ts": time.time(),
        }
        self._record_status(status_payload)
        self.append_event("supervisor_reset", {"reason": reset_reason, "rollback": rollback_res})
        self.audit_logger.append(
            event_type="supervisor",
            actor="supervisor",
            action="reset",
            details={"reason": reset_reason},
            outcome="reset",
        )
        return {"ok": True, "reset": True, "reason": reset_reason, "rollback": rollback_res}

    def apply_reset_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not verify_signed_command(
            payload,
            "RESET",
            self._secret,
            max_age_seconds=self.config.max_command_age_seconds,
            max_future_skew_seconds=self.config.max_future_skew_seconds,
            nonce_store_path=self.config.nonces_path(),
            consume_nonce=True,
        ):
            return {"ok": False, "error": "Invalid or expired signed RESET payload."}
        self.consume_reset_command()
        return self.clear_kill_latch(reset_reason=str(payload.get("reason") or "signed_reset"))

    def check_and_apply_reset(self) -> Optional[dict[str, Any]]:
        path = self.config.reset_cmd_path()
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        res = self.apply_reset_payload(payload)
        if res.get("ok"):
            return res
        return None

    def _load_anchors(self) -> dict[str, Any]:
        path = self.config.audit_anchors_path()
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _sign_anchor_payload(self, log_path: str, max_seq: int, max_hash: str) -> str:
        msg = f"{log_path}:{max_seq}:{max_hash}".encode("utf-8")
        return hmac.new(self._audit_key, msg, hashlib.sha256).hexdigest()

    def anchor_agent_audit(self, log_path: str, seq: int, entry_hash: str) -> dict[str, Any]:
        norm_path = os.path.realpath(os.path.abspath(log_path))
        with self._lock:
            anchors = self._load_anchors()
            rec = anchors.get(norm_path)
            if not isinstance(rec, dict):
                rec = {"log_path": norm_path, "max_seq": 0, "last_hash": GENESIS_HASH, "checkpoints": {}}

            prev_seq = int(rec.get("max_seq", 0))
            checkpoints = rec.get("checkpoints")
            if not isinstance(checkpoints, dict):
                checkpoints = {}

            if seq < prev_seq:
                return {"ok": False, "error": f"Audit rollback rejected: seq {seq} < anchored max_seq {prev_seq}"}
            if str(seq) in checkpoints and checkpoints[str(seq)] != entry_hash:
                return {"ok": False, "error": f"Audit equivocation rejected at seq {seq}"}

            checkpoints[str(seq)] = entry_hash
            # Keep bounded periodic checkpoints plus latest entries so re-chaining is caught at multiple offsets
            if len(checkpoints) > 256:
                keys = sorted(int(k) for k in checkpoints)
                kept = {str(k): checkpoints[str(k)] for k in (keys[:16] + keys[-240:])}
                checkpoints = kept

            rec["max_seq"] = max(prev_seq, int(seq))
            rec["last_hash"] = entry_hash
            rec["checkpoints"] = checkpoints
            rec["updated_at"] = time.time()
            rec["anchor_hmac"] = self._sign_anchor_payload(norm_path, rec["max_seq"], rec["last_hash"])
            anchors[norm_path] = rec
            _atomic_write_json(self.config.audit_anchors_path(), anchors)
            return {"ok": True, "max_seq": rec["max_seq"], "last_hash": rec["last_hash"]}

    def verify_agent_audit(
        self,
        log_path: str,
        checkpoints: list[dict[str, Any]],
        last_seq: int,
        last_hash: str,
    ) -> dict[str, Any]:
        norm_path = os.path.realpath(os.path.abspath(log_path))
        anchors = self._load_anchors()
        rec = anchors.get(norm_path)
        if not isinstance(rec, dict):
            return {"ok": False, "error": f"No supervisor anchor recorded for '{norm_path}'."}

        expected_hmac = self._sign_anchor_payload(
            norm_path,
            int(rec.get("max_seq", 0)),
            str(rec.get("last_hash", "")),
        )
        if not hmac.compare_digest(str(rec.get("anchor_hmac", "")), expected_hmac):
            return {"ok": False, "error": "Supervisor anchor HMAC verification failed."}

        anchored_max_seq = int(rec.get("max_seq", 0))
        anchored_last_hash = str(rec.get("last_hash", ""))
        if last_seq < anchored_max_seq:
            return {
                "ok": False,
                "error": f"Audit log truncated/rewritten: file has {last_seq} entries, supervisor anchored max_seq={anchored_max_seq}.",
            }
        if last_seq == anchored_max_seq and not hmac.compare_digest(str(last_hash), anchored_last_hash):
            return {
                "ok": False,
                "error": f"Audit head hash mismatch at seq {anchored_max_seq} (possible full re-chain tampering).",
            }

        file_map = {int(c["seq"]): str(c["entry_hash"]) for c in checkpoints if "seq" in c and "entry_hash" in c}
        saved_cp = rec.get("checkpoints") or {}
        if isinstance(saved_cp, dict):
            for seq_str, h_val in saved_cp.items():
                s_num = int(seq_str)
                if s_num not in file_map:
                    return {
                        "ok": False,
                        "error": f"Audit entry seq {s_num} missing from agent file despite supervisor anchor.",
                    }
                if not hmac.compare_digest(file_map[s_num], str(h_val)):
                    return {
                        "ok": False,
                        "error": f"Audit checkpoint mismatch at seq {s_num} (full re-chain tampering detected).",
                    }

        return {"ok": True, "anchored_max_seq": anchored_max_seq, "anchored_last_hash": anchored_last_hash}

    @staticmethod
    def _read_supervisor_owned_file(path: str) -> tuple[bool, str, str]:
        if os.path.islink(path):
            return False, "", f"Supervisor policy file '{path}' must not be a symlink."
        real_path = os.path.realpath(os.path.abspath(path))
        if not os.path.isfile(real_path):
            return False, "", f"Supervisor policy file '{path}' does not exist."
        if os.name == "posix":
            st = os.stat(real_path)
            euid = os.geteuid()
            if st.st_uid != euid and st.st_uid != 0:
                return False, "", f"Supervisor policy file '{path}' uid={st.st_uid} is not owned by supervisor uid={euid}."
            if (st.st_mode & 0o022) != 0:
                return False, "", f"Supervisor policy file '{path}' permissions {oct(st.st_mode & 0o777)} must not be group/world writable."
        try:
            with open(real_path, "r", encoding="utf-8") as fh:
                return True, fh.read(), ""
        except OSError as exc:
            return False, "", f"Failed reading supervisor policy file '{path}': {exc}"

    def _load_promotion_policy(self) -> tuple[bool, dict[str, Any], str]:
        cfg_path = (
            self.config.promotion_config_path
            or os.getenv("RA_ONE_SUPERVISOR_PROMOTION_CONFIG", "").strip()
        )
        file_cfg: dict[str, Any] = {}
        if cfg_path:
            ok_read, raw_txt, read_err = self._read_supervisor_owned_file(cfg_path)
            if not ok_read:
                return False, {}, read_err
            try:
                parsed = json.loads(raw_txt)
            except Exception as exc:
                return False, {}, f"Malformed supervisor promotion policy JSON: {exc}"
            if not isinstance(parsed, dict):
                return False, {}, "Supervisor promotion policy must be a JSON object."
            file_cfg = parsed

        def _resolve_script(code_key: str, path_key: str, direct_val: str) -> tuple[bool, str, str]:
            if direct_val and direct_val.strip():
                return True, direct_val, ""
            inline = str(file_cfg.get(code_key) or "").strip()
            if inline:
                return True, inline, ""
            script_path = str(file_cfg.get(path_key) or "").strip()
            if script_path:
                return self._read_supervisor_owned_file(script_path)
            return True, "", ""

        ok_t, test_code, err_t = _resolve_script("test_code", "test_script_path", self.config.promotion_test_code)
        if not ok_t:
            return False, {}, err_t
        ok_c, canary_code, err_c = _resolve_script("canary_code", "canary_script_path", self.config.promotion_canary_code)
        if not ok_c:
            return False, {}, err_c
        ok_p, post_flip_code, err_p = _resolve_script("post_flip_code", "post_flip_script_path", self.config.promotion_post_flip_code)
        if not ok_p:
            return False, {}, err_p

        if not test_code.strip() or not canary_code.strip():
            return (
                False,
                {},
                "Supervisor-side mandatory promotion test_code and canary_code must both be configured.",
            )

        sandbox_url = (
            self.config.promotion_sandbox_url
            or str(file_cfg.get("sandbox_url") or "")
            or os.getenv("RA_ONE_SANDBOX_URL", "")
        ).strip()
        sandbox_secret = (
            self.config.promotion_sandbox_secret
            or os.getenv("RA_ONE_SANDBOX_SECRET", "")
        ).strip()
        health_url = str(file_cfg.get("health_url") or "").strip()
        try:
            timeout_s = max(1, min(60, int(file_cfg.get("timeout_seconds", 15))))
        except (TypeError, ValueError):
            timeout_s = 15

        return True, {
            "test_code": test_code,
            "canary_code": canary_code,
            "post_flip_code": post_flip_code,
            "sandbox_url": sandbox_url,
            "sandbox_secret": sandbox_secret,
            "health_url": health_url,
            "timeout_seconds": timeout_s,
        }, ""

    @staticmethod
    def _collect_candidate_sandbox_files(root_dir: str) -> dict[str, str]:
        """Collect bounded regular source files from candidate/release tree without touching secrets or symlinks."""
        root_real = os.path.realpath(os.path.abspath(root_dir))
        skip_dirs = {".git", "__pycache__", ".raone_snapshots", ".raone_releases", ".raone_candidates", "data", "node_modules"}
        collected: dict[str, str] = {}
        total_bytes = 0
        for cur_root, dirs, files in os.walk(root_real):
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
            for fname in sorted(files):
                if len(collected) >= 32:
                    return collected
                if fname.startswith(".env"):
                    continue
                if not fname.endswith((".py", ".toml", ".json")):
                    continue
                fpath = os.path.join(cur_root, fname)
                if os.path.islink(fpath) or not os.path.isfile(fpath):
                    continue
                rel = os.path.relpath(fpath, root_real).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                        raw = fh.read()
                except OSError as exc:
                    _ = exc
                    continue
                b_len = len(raw.encode("utf-8", errors="replace"))
                if b_len > 60_000 or (total_bytes + b_len) > 450_000:
                    continue
                collected[rel] = raw
                total_bytes += b_len
        return collected

    @staticmethod
    def _run_in_promotion_sandbox(
        code: str,
        *,
        sandbox_url: str,
        sandbox_secret: str,
        sandbox_files: dict[str, str],
        timeout_seconds: int = 15,
    ) -> SandboxResult:
        if not sandbox_url or not sandbox_secret:
            msg = "Supervisor promotion requires remote sandbox_runner (RA_ONE_SANDBOX_URL + RA_ONE_SANDBOX_SECRET); local execution in supervisor is forbidden."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)

        backend = RemoteSandboxBackend(endpoint_url=sandbox_url, shared_secret=sandbox_secret)

        async def _exec() -> SandboxResult:
            return await backend.execute_python(
                code=code,
                timeout_seconds=timeout_seconds,
                learned_tools_dir="",
                sandbox_files=sandbox_files,
            )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_exec())

        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(lambda: asyncio.run(_exec())).result(timeout=float(timeout_seconds + 10))

    def _run_promote_ipc(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.release_manager is None:
            return {"ok": False, "stage": "supervisor_config", "reverted": False, "error": "Supervisor ReleaseManager not configured."}

        # S1(a): Supervisor MUST ignore any caller-supplied command, argv, canary, or post-flip code.
        ignored_fields = [k for k in ("test_cmd", "canary_code", "post_flip_check_code") if req.get(k)]
        if ignored_fields:
            self.audit_logger.append(
                event_type="tier_b_promote",
                actor="supervisor",
                action="ignored_caller_code",
                details={"ignored_fields": ignored_fields, "target_file": str(req.get("target_file") or "")},
                outcome="ignored",
            )

        mutation_id = str(req.get("mutation_id") or "").strip()
        cand_dir_raw = str(req.get("candidate_dir") or "").strip()
        target_file = str(req.get("target_file") or "").strip()
        expected_sha = str(req.get("expected_sha256") or "").strip()
        approval_token = str(req.get("approval_token") or "").strip()

        if not cand_dir_raw or not target_file or not expected_sha:
            return {
                "ok": False,
                "stage": "validation",
                "reverted": False,
                "error": "candidate_dir, target_file, and expected_sha256 are required.",
            }

        cand_real = os.path.realpath(os.path.abspath(cand_dir_raw))
        if not os.path.isdir(cand_real):
            return {"ok": False, "stage": "validation", "reverted": False, "error": f"Candidate directory '{cand_dir_raw}' not found."}

        cand_root_cfg = (self.config.candidates_root or os.getenv("RA_ONE_CANDIDATES_DIR", "")).strip()
        if cand_root_cfg:
            allowed_root = os.path.realpath(os.path.abspath(cand_root_cfg))
            if os.path.commonpath([allowed_root, cand_real]) != allowed_root or cand_real == allowed_root:
                return {"ok": False, "stage": "containment", "reverted": False, "error": "Candidate directory escapes configured candidates_root."}

        actual_sha = compute_tree_sha256(cand_real)
        if not hmac.compare_digest(actual_sha, expected_sha):
            self.audit_logger.append(
                event_type="tier_b_promote",
                actor="supervisor",
                action="hash_mismatch",
                details={"target_file": target_file, "candidate_dir": cand_real},
                outcome="rejected",
            )
            return {
                "ok": False,
                "stage": "hash_verify",
                "reverted": False,
                "error": f"Candidate SHA-256 mismatch (expected {expected_sha[:12]}, got {actual_sha[:12]}).",
            }

        cand_target = os.path.realpath(os.path.join(cand_real, target_file))
        if os.path.commonpath([cand_real, cand_target]) != cand_real or not os.path.isfile(cand_target):
            return {"ok": False, "stage": "containment", "reverted": False, "error": "Target file missing or escapes candidate dir."}

        # S1(c): Verify operator-signed, expiring, single-use promotion approval token bound to (sha256, target_file, mutation_id).
        # Verify signature/claims/replay non-destructively first, validate supervisor policy, then consume nonce atomically.
        if self.config.require_promotion_approval:
            with self._lock:
                tok_ok, tok_err = verify_promotion_approval_token(
                    approval_token,
                    expected_mutation_id=mutation_id,
                    expected_target_file=target_file,
                    expected_candidate_sha256=actual_sha,
                    secret=self._promotion_secret,
                    nonce_store_path=self.config.promotion_nonces_path(),
                    consume_nonce=False,
                )
            if not tok_ok:
                self.audit_logger.append(
                    event_type="tier_b_promote",
                    actor="supervisor",
                    action="approval_rejected",
                    details={"mutation_id": mutation_id, "target_file": target_file, "reason": tok_err},
                    outcome="rejected",
                )
                return {
                    "ok": False,
                    "stage": "operator_approval",
                    "reverted": False,
                    "error": tok_err,
                }

        # S1(a): Load mandatory supervisor-side policy (never from IPC).
        pol_ok, policy, pol_err = self._load_promotion_policy()
        if not pol_ok:
            return {
                "ok": False,
                "stage": "supervisor_policy",
                "reverted": False,
                "error": pol_err,
            }

        if self.config.require_promotion_approval:
            with self._lock:
                tok_ok2, tok_err2 = verify_promotion_approval_token(
                    approval_token,
                    expected_mutation_id=mutation_id,
                    expected_target_file=target_file,
                    expected_candidate_sha256=actual_sha,
                    secret=self._promotion_secret,
                    nonce_store_path=self.config.promotion_nonces_path(),
                    consume_nonce=True,
                )
            if not tok_ok2:
                return {
                    "ok": False,
                    "stage": "operator_approval",
                    "reverted": False,
                    "error": tok_err2,
                }

        with open(cand_target, "r", encoding="utf-8") as fh:
            new_code = fh.read()

        # Pure static AST syntax check inside supervisor (never imports or executes candidate code).
        if target_file.endswith(".py"):
            try:
                ast.parse(new_code, filename=target_file)
            except SyntaxError as exc:
                return {"ok": False, "stage": "syntax_check", "reverted": False, "error": f"SyntaxError: {exc}"}

        # S1(b): Execute supervisor-defined mandatory test suite & canary strictly in sandbox_runner (no secrets/no internet).
        sandbox_files = self._collect_candidate_sandbox_files(cand_real)
        test_res = self._run_in_promotion_sandbox(
            policy["test_code"],
            sandbox_url=policy["sandbox_url"],
            sandbox_secret=policy["sandbox_secret"],
            sandbox_files=sandbox_files,
            timeout_seconds=policy["timeout_seconds"],
        )
        if not test_res.success:
            stage_name = "supervisor_sandbox" if "remote sandbox_runner" in test_res.traceback_text else "test_suite"
            return {
                "ok": False,
                "stage": stage_name,
                "reverted": False,
                "error": f"Supervisor candidate test failed: {(test_res.traceback_text or test_res.stderr)[:300]}",
            }

        canary_res = self._run_in_promotion_sandbox(
            policy["canary_code"],
            sandbox_url=policy["sandbox_url"],
            sandbox_secret=policy["sandbox_secret"],
            sandbox_files=sandbox_files,
            timeout_seconds=policy["timeout_seconds"],
        )
        if not canary_res.success:
            return {
                "ok": False,
                "stage": "canary",
                "reverted": False,
                "error": f"Supervisor candidate canary failed: {(canary_res.traceback_text or canary_res.stderr)[:300]}",
            }

        audit_res = default_tier_b_auditor(cand_real, target_file, new_code, audit_logger=self.audit_logger)
        if not audit_res.get("approved"):
            return {
                "ok": False,
                "stage": "independent_audit",
                "reverted": False,
                "error": str(audit_res.get("reason") or "Independent audit rejected Tier-B candidate."),
            }

        rel_name = f"{os.path.basename(cand_real)}_{actual_sha[:8]}"
        immutable_release = os.path.join(self.release_manager.releases_root, rel_name)
        if not os.path.exists(immutable_release):
            shutil.copytree(
                cand_real,
                immutable_release,
                ignore=shutil.ignore_patterns(".git", "__pycache__", ".raone_snapshots", ".raone_releases"),
            )

        def _post_flip_health(cur_link: str) -> bool:
            if not os.path.isdir(cur_link):
                return False
            flipped_target = os.path.join(cur_link, target_file)
            if not os.path.isfile(flipped_target):
                return False
            if target_file.endswith(".py"):
                try:
                    with open(flipped_target, "r", encoding="utf-8") as fh:
                        flipped_src = fh.read()
                    ast.parse(flipped_src, filename=target_file)
                except (SyntaxError, OSError):
                    return False
            if self.config.promotion_health_fn is not None:
                return bool(self.config.promotion_health_fn(cur_link))
            if policy["post_flip_code"].strip():
                flipped_files = self._collect_candidate_sandbox_files(cur_link)
                pf_res = self._run_in_promotion_sandbox(
                    policy["post_flip_code"],
                    sandbox_url=policy["sandbox_url"],
                    sandbox_secret=policy["sandbox_secret"],
                    sandbox_files=flipped_files,
                    timeout_seconds=policy["timeout_seconds"],
                )
                return pf_res.success
            if policy["health_url"]:
                try:
                    req_h = urllib.request.Request(policy["health_url"], method="GET")
                    with urllib.request.urlopen(req_h, timeout=3.0) as resp:  # nosec B310
                        return 200 <= int(resp.status) < 300
                except Exception:
                    return False
            return True

        prom = self.release_manager.promote_release(immutable_release, _post_flip_health)
        self.audit_logger.append(
            event_type="tier_b_promote",
            actor="supervisor",
            action="promote_release",
            details={
                "mutation_id": mutation_id,
                "target_file": target_file,
                "candidate_sha256": actual_sha[:16],
                "ok": bool(prom.get("ok")),
                "reverted": bool(prom.get("reverted")),
            },
            outcome="ok" if prom.get("ok") else "reverted",
        )
        self.append_event("tier_b_promote", {"mutation_id": mutation_id, "target_file": target_file, "ok": prom.get("ok"), "reverted": prom.get("reverted")})
        if not prom.get("ok"):
            return {
                "ok": False,
                "stage": "supervisor_promote",
                "reverted": bool(prom.get("reverted", False)),
                "active_release": prom.get("active_release"),
                "error": str(prom.get("error") or "Post-flip health check failed; reverted."),
            }
        return {
            "ok": True,
            "stage": "promoted",
            "reverted": False,
            "mutation_id": mutation_id,
            "active_release": prom.get("active_release"),
            "last_known_good": prom.get("last_known_good"),
            "candidate_sha256": actual_sha,
        }

    def handle_ipc_request(self, req: dict[str, Any]) -> dict[str, Any]:
        op = str(req.get("op") or "").strip().lower()
        peer = req.get("_peer_cred") if isinstance(req.get("_peer_cred"), dict) else None

        if op == "reset":
            payload = req.get("payload") if isinstance(req.get("payload"), dict) else req
            return self.apply_reset_payload(payload)

        self.check_and_apply_reset()
        latch = self.is_kill_latched()

        if op == "status":
            return {"ok": True, "status": self.read_status()}

        if op == "allow_run":
            if latch is not None:
                return {
                    "ok": False,
                    "allowed": False,
                    "killed": True,
                    "reset_required": True,
                    "reason": str(latch.get("reason") or "kill_latched"),
                    "error": f"Supervisor kill state active ({latch.get('reason')}); run 'raone reset' before resuming.",
                }
            trig = self.check_triggers(time.time(), idle_without_heartbeat=True)
            if trig is not None:
                return {
                    "ok": False,
                    "allowed": False,
                    "killed": True,
                    "reset_required": True,
                    "reason": trig,
                    "error": f"Supervisor trigger active ({trig}); run 'raone reset' before starting.",
                }
            return {"ok": True, "allowed": True, "killed": False, "reset_required": False}

        if op == "register_pid":
            if latch is not None:
                return {
                    "ok": False,
                    "killed": True,
                    "reset_required": True,
                    "trigger": str(latch.get("reason") or "kill_latched"),
                    "error": "Supervisor kill state active; run 'raone reset' before resuming.",
                }
            peer_pid = peer.get("pid") if peer else None
            peer_uid = peer.get("uid") if peer else None
            req_pid = req.get("pid")
            target_pid = int(peer_pid) if (isinstance(peer_pid, int) and peer_pid > 1) else int(req_pid or 0)
            # K2: Never accept caller-supplied pgid; derive targets strictly from SO_PEERCRED + /proc.
            ok = self.register_worker(target_pid, run_id=str(req.get("run_id") or ""), peer_uid=peer_uid)
            return {"ok": ok, "pid": target_pid}

        if op == "gateway_usage":
            if latch is not None:
                return {
                    "ok": False,
                    "killed": True,
                    "reset_required": True,
                    "trigger": str(latch.get("reason") or "kill_latched"),
                    "error": "Supervisor kill state active; run 'raone reset' before resuming.",
                }
            rec_gw = self.record_gateway_usage(
                run_id=str(req.get("run_id") or ""),
                cost_usd=float(req.get("cost_usd", 0.0)),
                tokens_used=int(req.get("tokens_used", 0)),
                provider=str(req.get("provider") or ""),
                model=str(req.get("model") or ""),
            )
            trig = self.check_triggers(time.time(), idle_without_heartbeat=True)
            return {
                "ok": True,
                "cost_usd": rec_gw["cost_usd"],
                "tokens_used": rec_gw["tokens_used"],
                "trigger": trig,
                "killed": bool(trig),
            }

        if op == "heartbeat":
            if latch is not None:
                return {
                    "ok": False,
                    "killed": True,
                    "reset_required": True,
                    "trigger": str(latch.get("reason") or "kill_latched"),
                    "error": "Supervisor kill state active; run 'raone reset' before resuming.",
                }
            peer_pid = peer.get("pid") if peer else None
            peer_uid = peer.get("uid") if peer else None
            req_pid = req.get("pid")
            target_pid = int(peer_pid) if (isinstance(peer_pid, int) and peer_pid > 1) else (int(req_pid) if isinstance(req_pid, int) and req_pid > 1 else None)
            run_id_val = str(req.get("run_id") or "")
            if target_pid is not None:
                self.register_worker(target_pid, run_id=run_id_val, peer_uid=peer_uid)

            reported_cost = max(0.0, float(req.get("cost_usd", 0.0)))
            reported_tokens = max(0, int(req.get("tokens_used", 0)))
            usage_key = run_id_val or "__global__"
            with self._lock:
                gw_rec = self._gateway_usage.get(usage_key, {})
                prev_rec = self._run_usage.get(usage_key, {})
                gw_cost = float(gw_rec.get("cost_usd", 0.0))
                gw_tokens = int(gw_rec.get("tokens_used", 0))
                prev_cost = float(prev_rec.get("cost_usd", 0.0))
                prev_tokens = int(prev_rec.get("tokens_used", 0))
                usage_mismatch = (
                    (reported_cost + 1e-6 < gw_cost)
                    or (reported_cost + 1e-6 < prev_cost)
                    or (reported_tokens < gw_tokens)
                    or (reported_tokens < prev_tokens)
                )
                effective_cost = max(reported_cost, gw_cost, prev_cost)
                effective_tokens = max(reported_tokens, gw_tokens, prev_tokens)
                self._run_usage[usage_key] = {
                    "cost_usd": effective_cost,
                    "tokens_used": effective_tokens,
                }

            if usage_mismatch:
                mismatch_details = {
                    "run_id": run_id_val,
                    "reported_cost_usd": reported_cost,
                    "gateway_cost_usd": gw_cost,
                    "previous_cost_usd": prev_cost,
                    "effective_cost_usd": effective_cost,
                    "reported_tokens": reported_tokens,
                    "gateway_tokens": gw_tokens,
                    "previous_tokens": prev_tokens,
                    "effective_tokens": effective_tokens,
                }
                self.audit_logger.append(
                    event_type="security",
                    actor="supervisor",
                    action="heartbeat_usage_mismatch",
                    details=mismatch_details,
                    outcome="tamper_detected",
                    run_id=run_id_val,
                )
                self.append_event("heartbeat_usage_mismatch", mismatch_details)

            write_heartbeat(
                state_dir=self.config.state_dir,
                run_id=run_id_val,
                cost_usd=effective_cost,
                tokens_used=effective_tokens,
                pid=target_pid,
                seq=int(req.get("seq", 0)),
                step=str(req.get("step") or ""),
                extra={
                    "reported_cost_usd": reported_cost,
                    "reported_tokens": reported_tokens,
                    "gateway_cost_usd": gw_cost,
                    "gateway_tokens": gw_tokens,
                    "usage_verified": not usage_mismatch,
                },
            )
            trig = self.check_triggers(time.time())
            return {
                "ok": True,
                "trigger": trig,
                "killed": bool(trig),
                "effective_cost_usd": effective_cost,
                "effective_tokens_used": effective_tokens,
                "usage_verified": not usage_mismatch,
            }

        if op == "audit_append":
            rec = self.audit_logger.append(
                event_type=str(req.get("event_type") or "event"),
                actor=str(req.get("actor") or "agent"),
                action=str(req.get("action") or ""),
                details=req.get("details") if isinstance(req.get("details"), dict) else {},
                outcome=str(req.get("outcome") or "ok"),
                run_id=str(req.get("run_id") or ""),
            )
            return {"ok": True, "seq": rec["seq"], "entry_hash": rec["entry_hash"], "hmac_sig": rec.get("hmac_sig")}

        if op == "audit_anchor":
            log_path = str(req.get("log_path") or "").strip()
            seq = int(req.get("seq", 0))
            entry_hash = str(req.get("entry_hash") or "").strip()
            if not log_path or seq < 1 or not entry_hash:
                return {"ok": False, "error": "Invalid audit_anchor payload"}
            return self.anchor_agent_audit(log_path, seq, entry_hash)

        if op == "audit_verify":
            log_path = str(req.get("log_path") or "").strip()
            checkpoints = req.get("checkpoints") if isinstance(req.get("checkpoints"), list) else []
            last_seq = int(req.get("last_seq", 0))
            last_hash = str(req.get("last_hash") or "")
            return self.verify_agent_audit(log_path, checkpoints, last_seq, last_hash)

        if op == "promote":
            if latch is not None:
                return {
                    "ok": False,
                    "stage": "supervisor_killed",
                    "reverted": False,
                    "error": "Supervisor kill state active; run 'raone reset' before promoting.",
                }
            return self._run_promote_ipc(req)

        return {"ok": False, "error": f"Unknown IPC operation '{op}'."}

    def append_event(self, event_type: str, details: dict[str, Any]) -> None:
        os.makedirs(self.config.state_dir, exist_ok=True)
        rec = {"ts": time.time(), "event": event_type, **details}
        line = redact_secrets(json.dumps(rec))
        with open(self.config.events_log_path(), "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def read_events(self, limit: int = 100) -> list[dict[str, Any]]:
        path = self.config.events_log_path()
        if not os.path.exists(path):
            return []
        out: list[dict[str, Any]] = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    item = json.loads(s)
                    if isinstance(item, dict):
                        out.append(item)
                except json.JSONDecodeError as exc:
                    _ = exc
                    continue
        return out[-max(1, limit):]

    def read_heartbeat(self) -> Optional[dict[str, Any]]:
        hb_path = self.config.heartbeat_path()
        if not os.path.exists(hb_path):
            return None
        try:
            with open(hb_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def consume_kill_command(self) -> bool:
        path = self.config.kill_cmd_path()
        if os.path.exists(path):
            os.remove(path)
            return True
        return False

    def consume_reset_command(self) -> bool:
        path = self.config.reset_cmd_path()
        if os.path.exists(path):
            os.remove(path)
            return True
        return False

    def check_triggers(
        self,
        started_at: float,
        health_check_fn: Optional[Callable[[], bool]] = None,
        *,
        idle_without_heartbeat: bool = False,
    ) -> Optional[str]:
        now = time.time()
        sentinel = self.config.resolved_sentinel_path()
        if os.path.exists(sentinel):
            return f"kill_sentinel:{sentinel}"

        kill_cmd_path = self.config.kill_cmd_path()
        if os.path.exists(kill_cmd_path):
            with contextlib.suppress(OSError, json.JSONDecodeError, ValueError):
                with open(kill_cmd_path, "r", encoding="utf-8") as f:
                    cmd_data = json.load(f)
                if verify_signed_command(
                    cmd_data,
                    "KILL",
                    self._secret,
                    max_age_seconds=self.config.max_command_age_seconds,
                    max_future_skew_seconds=self.config.max_future_skew_seconds,
                    nonce_store_path=self.config.nonces_path(),
                    consume_nonce=True,
                    now=now,
                ):
                    return f"signed_kill:{cmd_data.get('reason', 'manual')}"

        hb = self.read_heartbeat()
        has_active_workers = bool(self._registered_workers)
        if not idle_without_heartbeat or hb is not None or has_active_workers:
            if hb is not None:
                hb_ts = float(hb.get("ts", started_at))
            elif has_active_workers:
                worker_times = [float(w.get("ts", started_at)) for w in self._registered_workers.values()]
                hb_ts = min(worker_times) if worker_times else started_at
            else:
                hb_ts = started_at

            if hb:
                seq = int(hb.get("seq", 0))
                if self._last_progress_seq is None or seq > self._last_progress_seq:
                    self._last_progress_seq = seq
                    self._last_progress_ts = now
                elif self.config.stall_seconds > 0 and (now - self._last_progress_ts) > self.config.stall_seconds:
                    return f"progress_stalled:{now - self._last_progress_ts:.2f}s>{self.config.stall_seconds}s"

            if (now - hb_ts) > self.config.lease_seconds:
                return f"dead_man_lease_expired:{now - hb_ts:.2f}s>{self.config.lease_seconds}s"

        if self.config.max_wall_seconds > 0 and (now - started_at) > self.config.max_wall_seconds:
            return f"wall_budget_exceeded:{now - started_at:.2f}s>{self.config.max_wall_seconds}s"

        if self.config.max_budget_usd > 0:
            hb_cost = float(hb.get("cost_usd", 0.0)) if hb else 0.0
            with self._lock:
                gw_max = max((float(v.get("cost_usd", 0.0)) for v in self._gateway_usage.values()), default=0.0)
                run_max = max((float(v.get("cost_usd", 0.0)) for v in self._run_usage.values()), default=0.0)
            cost = max(hb_cost, gw_max, run_max)
            if cost > self.config.max_budget_usd:
                return f"usd_budget_exceeded:{cost:.4f}>{self.config.max_budget_usd:.4f}"

        if self.watchdog is not None and self.watchdog.armed:
            pulsed = self.watchdog.pulse()
            if not pulsed and not self.watchdog.armed:
                return "hardware_watchdog_unacked_cutoff"

        if health_check_fn is not None:
            try:
                ok = bool(health_check_fn())
            except Exception:
                ok = False
            if ok:
                self.health_failures = 0
            else:
                self.health_failures += 1
                if self.health_failures >= self.config.max_health_failures:
                    return f"repeated_health_failures:{self.health_failures}"

        return None

    def _record_status(self, payload: dict[str, Any]) -> None:
        _atomic_write_json(self.config.status_path(), payload)

    def read_status(self) -> dict[str, Any]:
        self.check_and_apply_reset()
        path = self.config.status_path()
        hb = self.read_heartbeat()
        latch = self.is_kill_latched()
        base: dict[str, Any] = {
            "sentinel_present": os.path.exists(self.config.resolved_sentinel_path()),
            "sentinel_path": self.config.resolved_sentinel_path(),
            "heartbeat": hb,
            "lease_seconds": self.config.lease_seconds,
            "registered_workers": len(self._registered_workers),
            "killed": bool(latch),
            "reset_required": bool(latch),
            "kill_reason": str(latch.get("reason") or "") if latch else "",
        }
        if os.path.exists(path):
            with contextlib.suppress(OSError, json.JSONDecodeError, ValueError):
                with open(path, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                if isinstance(saved, dict):
                    base.update(saved)
        if latch is not None:
            base["killed"] = True
            base["reset_required"] = True
            base["kill_reason"] = str(latch.get("reason") or base.get("reason") or "")
        return base

    def enforce_stray_kill(self) -> list[int]:
        """Kill any agent UID / registered worker PIDs running while kill_latch is active."""
        targets = self._collect_kill_targets()
        killed_pids: list[int] = []
        for pid in targets:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
                killed_pids.append(pid)
        return killed_pids

    def enforce_kill(self, reason: str) -> dict[str, Any]:
        """Enforce SIGKILL across /proc-derived agent UID + SO_PEERCRED PID targets, cut actuators, and latch kill state."""
        killed_pids: list[int] = []
        killed_pgids: list[int] = []
        errors: list[str] = []

        # Latch kill state before issuing signals so concurrent IPC callers see killed=True immediately.
        self.set_kill_latch(reason=reason, killed_pids=[])

        my_pid = os.getpid()
        my_pgrp = os.getpgrp() if os.name == "posix" else None

        # Only kill supervisor-created session PGIDs (never requester-supplied PGIDs)
        for pgid in sorted(self._supervisor_owned_pgids):
            if os.name == "posix" and pgid > 1 and pgid != my_pgrp:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                    killed_pgids.append(pgid)
                except ProcessLookupError as exc:
                    _ = exc
                except PermissionError as exc:
                    errors.append(f"killpg({pgid}): {exc}")

        # 2 passes catch fast fork-before-death children without touching PID 1 or supervisor ancestors
        seen_killed: set[int] = set()
        for _ in range(2):
            targets = self._collect_kill_targets()
            new_hits = 0
            for pid in targets:
                if pid <= 1 or pid == my_pid or pid in seen_killed:
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed_pids.append(pid)
                    seen_killed.add(pid)
                    new_hits += 1
                except ProcessLookupError as exc:
                    _ = exc
                except PermissionError as exc:
                    errors.append(f"kill({pid}): {exc}")
            if new_hits == 0:
                break

        act_res = cut_actuators(controller=self.actuators, watchdog=self.watchdog)
        container_stop_res = None
        if self.container_stop_fn is not None:
            try:
                container_stop_res = self.container_stop_fn(reason)
            except Exception as exc:
                container_stop_res = {"ok": False, "error": str(exc)}

        reset_res = None
        if os.path.exists(self.config.reset_cmd_path()) and self.release_manager is not None:
            with contextlib.suppress(OSError, json.JSONDecodeError, ValueError):
                with open(self.config.reset_cmd_path(), "r", encoding="utf-8") as f:
                    reset_payload = json.load(f)
                if verify_signed_command(
                    reset_payload,
                    "RESET",
                    self._secret,
                    max_age_seconds=self.config.max_command_age_seconds,
                    max_future_skew_seconds=self.config.max_future_skew_seconds,
                    nonce_store_path=self.config.nonces_path(),
                    consume_nonce=True,
                ):
                    reset_res = self.release_manager.rollback_to_last_known_good(quarantine_tainted=True)

        self.set_kill_latch(reason=reason, killed_pids=killed_pids)
        res = {
            "killed": True,
            "reset_required": True,
            "reason": reason,
            "killed_pids": killed_pids,
            "killed_pgids": killed_pgids,
            "errors": errors,
            "actuators": act_res,
            "container_stop": container_stop_res,
            "reset": reset_res,
            "ts": time.time(),
        }
        self._record_status(res)
        self.append_event("enforced_kill", {"reason": reason, "killed_pids": killed_pids, "killed_pgids": killed_pgids})
        self.audit_logger.append(
            event_type="supervisor",
            actor="supervisor",
            action="enforce_kill",
            details={"reason": reason, "killed_pids": killed_pids, "killed_pgids": killed_pgids},
            outcome="killed",
        )
        return res

    def terminate_child(self, proc: subprocess.Popen[Any], reason: str) -> dict[str, Any]:
        killed_pg = False
        with contextlib.suppress(ProcessLookupError):
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
                killed_pg = True
            else:
                proc.kill()
        with contextlib.suppress(Exception):
            proc.wait(timeout=3.0)

        enforced = self.enforce_kill(reason)
        result = {
            "killed": True,
            "reset_required": True,
            "killed_process_group": killed_pg,
            "pid": proc.pid,
            "reason": reason,
            "actuators": enforced["actuators"],
            "container_stop": enforced["container_stop"],
            "reset": enforced["reset"],
            "ts": enforced["ts"],
        }
        self._record_status(result)
        self.append_event("child_killed", {"pid": proc.pid, "reason": reason, "killed_process_group": killed_pg})
        return result

    def supervise_command(
        self,
        cmd: list[str],
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        user: Optional[str] = None,
        health_check_fn: Optional[Callable[[], bool]] = None,
    ) -> dict[str, Any]:
        """Launch child in a new session/process-group and enforce kill/lease/budget triggers."""
        started_at = time.time()
        popen_kwargs: dict[str, Any] = {
            "cwd": cwd,
            "env": env,
            "start_new_session": True,
        }
        if user:
            if os.name != "posix" or os.geteuid() != 0:
                raise SupervisorSecurityError(
                    f"Cannot drop child privileges to user '{user}' (requires POSIX root euid=0; failing closed)."
                )
            popen_kwargs["user"] = user

        write_heartbeat(state_dir=self.config.state_dir, run_id="supervisor_boot", pid=os.getpid(), seq=1, step="boot")
        proc = subprocess.Popen(cmd, **popen_kwargs)
        self.register_worker(proc.pid, pgid=proc.pid, run_id="supervised_child", supervisor_owned_pgid=True)
        self._record_status({"running": True, "pid": proc.pid, "started_at": started_at})
        self.append_event("child_started", {"pid": proc.pid, "cmd": cmd[:4]})

        while True:
            rc = proc.poll()
            if rc is not None:
                res = {
                    "killed": False,
                    "exit_code": rc,
                    "pid": proc.pid,
                    "reason": "child_exited",
                    "ts": time.time(),
                }
                self._record_status(res)
                self.append_event("child_exited", {"pid": proc.pid, "exit_code": rc})
                return res

            trigger = self.check_triggers(started_at, health_check_fn=health_check_fn)
            if trigger is not None:
                return self.terminate_child(proc, trigger)

            time.sleep(self.config.poll_interval_seconds)
