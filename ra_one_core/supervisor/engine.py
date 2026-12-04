import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from hardware_watchdog import ActuatorController, HardwareWatchdog, cut_actuators
from redaction import redact_secrets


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
                ignore=shutil.ignore_patterns(".git", ".raone_releases", ".raone_snapshots", "data", "__pycache__", "node_modules"),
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
    """External supervisor enforcing kill sentinel, anti-replay signed commands, lease/progress, budgets, and cutoff."""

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
        self.release_manager = release_manager
        self.actuators = actuator_controller
        self.watchdog = watchdog
        self.container_stop_fn = container_stop_fn
        self.health_failures = 0
        self._last_progress_seq: Optional[int] = None
        self._last_progress_ts: float = time.time()

    def handle_ipc_request(self, req: dict[str, Any]) -> dict[str, Any]:
        op = str(req.get("op") or "").strip().lower()
        if op == "heartbeat":
            write_heartbeat(
                state_dir=self.config.state_dir,
                run_id=str(req.get("run_id") or ""),
                cost_usd=float(req.get("cost_usd", 0.0)),
                tokens_used=int(req.get("tokens_used", 0)),
                seq=int(req.get("seq", 0)),
                step=str(req.get("step") or ""),
            )
            trig = self.check_triggers(time.time())
            return {"ok": True, "trigger": trig, "killed": bool(trig)}
        if op == "status":
            return {"ok": True, "status": self.read_status()}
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

        container_stop_res = None
        if self.container_stop_fn is not None:
            try:
                container_stop_res = self.container_stop_fn(reason)
            except Exception as exc:
                container_stop_res = {"ok": False, "error": str(exc)}

        act_res = cut_actuators(controller=self.actuators, watchdog=self.watchdog)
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

        result = {
            "killed": True,
            "killed_process_group": killed_pg,
            "pid": proc.pid,
            "reason": reason,
            "actuators": act_res,
            "container_stop": container_stop_res,
            "reset": reset_res,
            "ts": time.time(),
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
