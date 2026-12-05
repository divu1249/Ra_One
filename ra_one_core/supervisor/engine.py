import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from audit_log import AuditLogger, GENESIS_HASH, default_tier_b_auditor
from hardware_watchdog import ActuatorController, HardwareWatchdog, cut_actuators
from redaction import redact_secrets
from sandbox import run_python_sandbox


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
            except OSError:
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

    def workers_path(self) -> str:
        return os.path.join(self.state_dir, "registered_workers.json")

    def audit_chain_path(self) -> str:
        return os.path.join(self.state_dir, "audit_chain.jsonl")

    def audit_anchors_path(self) -> str:
        return os.path.join(self.state_dir, "audit_anchors.json")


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


def write_signed_reset_command(
    state_dir: str = "data/supervisor",
    reason: str = "manual_reset",
    secret: Optional[bytes] = None,
    require_secret: Optional[bool] = None,
) -> str:
    sec = resolve_supervisor_secret(secret, require_configured=require_secret)
    ts = time.time()
    nonce = secrets.token_hex(12)
    cmd_path = os.path.join(state_dir, "reset.cmd.json")
    sig = sign_supervisor_command("RESET", reason, ts, sec, nonce=nonce)
    _atomic_write_json(cmd_path, {"command": "RESET", "reason": reason, "ts": ts, "nonce": nonce, "sig": sig})
    return cmd_path


def _load_nonces(path: str) -> dict[str, float]:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k): float(v) for k, v in data.items()}
    except Exception:
        pass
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
) -> None:
    path = os.path.join(state_dir, "heartbeat.json")
    _atomic_write_json(
        path,
        {
            "ts": time.time(),
            "pid": pid if pid is not None else os.getpid(),
            "run_id": run_id,
            "seq": int(seq),
            "step": str(step),
            "cost_usd": float(cost_usd),
            "tokens_used": int(tokens_used),
        },
    )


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
        self._registered_workers: dict[int, dict[str, Any]] = self._load_workers()

    def _load_workers(self) -> dict[int, dict[str, Any]]:
        path = self.config.workers_path()
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                return {int(k): v for k, v in raw.items() if str(k).isdigit() and isinstance(v, dict)}
        except Exception:
            pass
        return {}

    def _save_workers_unlocked(self) -> None:
        _atomic_write_json(self.config.workers_path(), {str(k): v for k, v in self._registered_workers.items()})

    def register_worker(self, pid: int, pgid: Optional[int] = None, run_id: str = "") -> bool:
        if pid <= 1 or pid == os.getpid() or pid == os.getppid():
            return False
        resolved_pgid = pgid
        if resolved_pgid is None and os.name == "posix":
            try:
                resolved_pgid = os.getpgid(pid)
            except OSError:
                resolved_pgid = pid
        if resolved_pgid is not None and (resolved_pgid <= 1 or resolved_pgid == os.getpgrp()):
            resolved_pgid = None
        with self._lock:
            self._registered_workers[int(pid)] = {
                "pid": int(pid),
                "pgid": int(resolved_pgid) if resolved_pgid is not None else None,
                "run_id": str(run_id or ""),
                "ts": time.time(),
            }
            self._save_workers_unlocked()
        return True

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

    def _run_promote_ipc(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.release_manager is None:
            return {"ok": False, "stage": "supervisor_config", "reverted": False, "error": "Supervisor ReleaseManager not configured."}

        cand_dir_raw = str(req.get("candidate_dir") or "").strip()
        target_file = str(req.get("target_file") or "").strip()
        expected_sha = str(req.get("expected_sha256") or "").strip()
        canary_code = req.get("canary_code")
        test_cmd = req.get("test_cmd")
        post_flip_code = req.get("post_flip_check_code")

        if not cand_dir_raw or not target_file or not expected_sha:
            return {"ok": False, "stage": "validation", "reverted": False, "error": "candidate_dir, target_file, and expected_sha256 are required."}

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

        with open(cand_target, "r", encoding="utf-8") as fh:
            new_code = fh.read()

        if target_file.endswith(".py"):
            comp = subprocess.run([sys.executable, "-m", "py_compile", cand_target], capture_output=True, text=True, timeout=10)
            if comp.returncode != 0:
                return {"ok": False, "stage": "compile_check", "reverted": False, "error": comp.stderr[:300]}

        if isinstance(test_cmd, list) and test_cmd:
            t_proc = subprocess.run([str(x) for x in test_cmd], cwd=cand_real, capture_output=True, text=True, timeout=30, shell=False)
            if t_proc.returncode != 0:
                return {
                    "ok": False,
                    "stage": "test_suite",
                    "reverted": False,
                    "error": f"Candidate test suite failed (exit {t_proc.returncode}): {(t_proc.stderr or t_proc.stdout)[:300]}",
                }

        if isinstance(canary_code, str) and canary_code.strip():
            canary_res = run_python_sandbox(canary_code, timeout_seconds=10, learned_tools_dir="")
            if not canary_res.success:
                return {
                    "ok": False,
                    "stage": "canary",
                    "reverted": False,
                    "error": f"Candidate canary failed: {canary_res.traceback_text[:300]}",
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
                comp_flipped = subprocess.run([sys.executable, "-m", "py_compile", flipped_target], capture_output=True, text=True, timeout=10)
                if comp_flipped.returncode != 0:
                    return False
            if isinstance(post_flip_code, str) and post_flip_code.strip():
                proc = subprocess.run(
                    [sys.executable, "-c", post_flip_code],
                    cwd=cur_link,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                return proc.returncode == 0
            return True

        prom = self.release_manager.promote_release(immutable_release, _post_flip_health)
        self.audit_logger.append(
            event_type="tier_b_promote",
            actor="supervisor",
            action="promote_release",
            details={
                "target_file": target_file,
                "candidate_sha256": actual_sha[:16],
                "ok": bool(prom.get("ok")),
                "reverted": bool(prom.get("reverted")),
            },
            outcome="ok" if prom.get("ok") else "reverted",
        )
        self.append_event("tier_b_promote", {"target_file": target_file, "ok": prom.get("ok"), "reverted": prom.get("reverted")})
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
            "active_release": prom.get("active_release"),
            "last_known_good": prom.get("last_known_good"),
            "candidate_sha256": actual_sha,
        }

    def handle_ipc_request(self, req: dict[str, Any]) -> dict[str, Any]:
        op = str(req.get("op") or "").strip().lower()
        peer = req.get("_peer_cred") if isinstance(req.get("_peer_cred"), dict) else None

        if op == "register_pid":
            peer_pid = peer.get("pid") if peer else None
            req_pid = req.get("pid")
            target_pid = int(peer_pid) if (isinstance(peer_pid, int) and peer_pid > 1) else int(req_pid or 0)
            req_pgid = req.get("pgid")
            pgid_val = int(req_pgid) if isinstance(req_pgid, int) and req_pgid > 1 else None
            ok = self.register_worker(target_pid, pgid=pgid_val, run_id=str(req.get("run_id") or ""))
            return {"ok": ok, "pid": target_pid}

        if op == "heartbeat":
            peer_pid = peer.get("pid") if peer else None
            req_pid = req.get("pid")
            target_pid = int(peer_pid) if (isinstance(peer_pid, int) and peer_pid > 1) else (int(req_pid) if isinstance(req_pid, int) and req_pid > 1 else None)
            if target_pid is not None:
                req_pgid = req.get("pgid")
                pgid_val = int(req_pgid) if isinstance(req_pgid, int) and req_pgid > 1 else None
                self.register_worker(target_pid, pgid=pgid_val, run_id=str(req.get("run_id") or ""))

            write_heartbeat(
                state_dir=self.config.state_dir,
                run_id=str(req.get("run_id") or ""),
                cost_usd=float(req.get("cost_usd", 0.0)),
                tokens_used=int(req.get("tokens_used", 0)),
                pid=target_pid,
                seq=int(req.get("seq", 0)),
                step=str(req.get("step") or ""),
            )
            trig = self.check_triggers(time.time())
            return {"ok": True, "trigger": trig, "killed": bool(trig)}

        if op == "status":
            return {"ok": True, "status": self.read_status()}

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
                except json.JSONDecodeError:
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

    def check_triggers(self, started_at: float, health_check_fn: Optional[Callable[[], bool]] = None) -> Optional[str]:
        now = time.time()
        sentinel = self.config.resolved_sentinel_path()
        if os.path.exists(sentinel):
            return f"kill_sentinel:{sentinel}"

        kill_cmd_path = self.config.kill_cmd_path()
        if os.path.exists(kill_cmd_path):
            try:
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
            except Exception:
                pass

        hb = self.read_heartbeat()
        hb_ts = float(hb.get("ts", started_at)) if hb else started_at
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

        if hb and self.config.max_budget_usd > 0:
            cost = float(hb.get("cost_usd", 0.0))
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
        path = self.config.status_path()
        hb = self.read_heartbeat()
        base: dict[str, Any] = {
            "sentinel_present": os.path.exists(self.config.resolved_sentinel_path()),
            "sentinel_path": self.config.resolved_sentinel_path(),
            "heartbeat": hb,
            "lease_seconds": self.config.lease_seconds,
            "registered_workers": len(self._registered_workers),
        }
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                if isinstance(saved, dict):
                    base.update(saved)
            except Exception:
                pass
        return base

    def enforce_kill(self, reason: str) -> dict[str, Any]:
        """Enforce SIGKILL across all registered external/IPC worker PIDs/PGIDs, cut actuators, and optionally reset."""
        killed_pids: list[int] = []
        killed_pgids: list[int] = []
        errors: list[str] = []
        with self._lock:
            workers = list(self._registered_workers.values())

        my_pid = os.getpid()
        my_pgrp = os.getpgrp() if os.name == "posix" else None

        for w in workers:
            pid = int(w.get("pid", 0))
            pgid = w.get("pgid")
            if pid <= 1 or pid == my_pid:
                continue
            if os.name == "posix" and isinstance(pgid, int) and pgid > 1 and pgid != my_pgrp:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                    killed_pgids.append(pgid)
                except ProcessLookupError:
                    pass
                except PermissionError as exc:
                    errors.append(f"killpg({pgid}): {exc}")
            try:
                os.kill(pid, signal.SIGKILL)
                killed_pids.append(pid)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                errors.append(f"kill({pid}): {exc}")

        act_res = cut_actuators(controller=self.actuators, watchdog=self.watchdog)
        container_stop_res = None
        if self.container_stop_fn is not None:
            try:
                container_stop_res = self.container_stop_fn(reason)
            except Exception as exc:
                container_stop_res = {"ok": False, "error": str(exc)}

        reset_res = None
        if os.path.exists(self.config.reset_cmd_path()) and self.release_manager is not None:
            try:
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
            except Exception:
                pass

        res = {
            "killed": True,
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
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
                killed_pg = True
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3.0)
        except Exception:
            pass

        enforced = self.enforce_kill(reason)
        result = {
            "killed": True,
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
        self.register_worker(proc.pid, pgid=proc.pid, run_id="supervised_child")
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
