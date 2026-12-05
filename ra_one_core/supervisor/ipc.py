import json
import os
import socket
import struct
import threading
import time
from typing import Any, Callable, Optional


def _extract_peer_cred(conn: socket.socket) -> Optional[dict[str, int]]:
    """Extract peer (pid, uid, gid) via SO_PEERCRED on Linux when supported."""
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": int(pid), "uid": int(uid), "gid": int(gid)}
    except OSError:
        return None


class SupervisorIPCServer:
    """Unix-domain-socket IPC server owned by external Supervisor process (D2 isolation)."""

    def __init__(
        self,
        socket_path: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        allowed_uids: Optional[tuple[int, ...]] = None,
    ) -> None:
        self.socket_path = socket_path
        self.handler = handler
        self.allowed_uids = allowed_uids
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def start(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.socket_path))
        os.makedirs(parent, exist_ok=True)
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.socket_path)
        try:
            os.chmod(self.socket_path, 0o660)
        except OSError:
            pass
        raw_gid = os.getenv("RA_ONE_IPC_GID", "").strip()
        if raw_gid.isdigit():
            try:
                os.chown(self.socket_path, -1, int(raw_gid))
            except OSError:
                pass
        srv.listen(32)
        srv.settimeout(0.25)
        self._sock = srv
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="raone-sup-ipc")
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    peer = _extract_peer_cred(conn)
                    if self.allowed_uids is not None and peer is not None:
                        if peer["uid"] not in self.allowed_uids:
                            conn.sendall(
                                (json.dumps({"ok": False, "error": f"Unauthorized peer uid {peer['uid']}"}) + "\n").encode("utf-8")
                            )
                            continue
                    conn.settimeout(30.0)
                    raw = b""
                    while len(raw) < 1_048_576:
                        chunk = conn.recv(8192)
                        if not chunk:
                            break
                        raw += chunk
                        if b"\n" in raw:
                            break
                    line = raw.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                    req = json.loads(line) if line else {}
                    if not isinstance(req, dict):
                        resp = {"ok": False, "error": "Invalid IPC request"}
                    else:
                        if peer is not None:
                            req = {**req, "_peer_cred": peer}
                        resp = self.handler(req)
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                try:
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass


class SupervisorIPCClient:
    """Client used by agent process to communicate with external Supervisor without holding supervisor secrets."""

    def __init__(self, socket_path: Optional[str] = None, timeout_seconds: float = 2.0) -> None:
        raw = socket_path if socket_path is not None else os.getenv("RA_ONE_SUPERVISOR_SOCKET", "")
        self.socket_path = raw.strip()
        self.timeout_seconds = max(0.2, float(timeout_seconds))

    @property
    def configured(self) -> bool:
        return bool(self.socket_path)

    @property
    def socket_exists(self) -> bool:
        return bool(self.socket_path and os.path.exists(self.socket_path))

    def call(self, payload: dict[str, Any], timeout_override: Optional[float] = None) -> dict[str, Any]:
        if not self.socket_path:
            return {"ok": False, "reachable": False, "error": "RA_ONE_SUPERVISOR_SOCKET is not configured."}
        timeout_val = max(0.2, float(timeout_override)) if timeout_override is not None else self.timeout_seconds
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.settimeout(timeout_val)
                cli.connect(self.socket_path)
                cli.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                chunks: list[bytes] = []
                while True:
                    data = cli.recv(8192)
                    if not data:
                        break
                    chunks.append(data)
                    if b"\n" in data:
                        break
                raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
                if not raw:
                    return {"ok": False, "reachable": False, "error": "Empty IPC response"}
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    parsed.setdefault("reachable", True)
                    return parsed
                return {"ok": False, "reachable": True, "error": "Malformed IPC response"}
        except OSError as exc:
            return {"ok": False, "reachable": False, "error": f"supervisor unreachable: {exc}"}
        except Exception as exc:
            return {"ok": False, "reachable": False, "error": f"supervisor unreachable: {exc}"}

    def register_worker(
        self,
        *,
        run_id: str = "",
        pid: Optional[int] = None,
        pgid: Optional[int] = None,
    ) -> dict[str, Any]:
        actual_pid = pid if pid is not None else os.getpid()
        if pgid is None:
            try:
                pgid = os.getpgrp()
            except Exception:
                pgid = actual_pid
        return self.call(
            {
                "op": "register_pid",
                "run_id": run_id,
                "pid": int(actual_pid),
                "pgid": int(pgid),
                "ts": time.time(),
            }
        )

    def send_heartbeat(
        self,
        run_id: str,
        seq: int,
        step: str = "",
        cost_usd: float = 0.0,
        tokens_used: int = 0,
        pid: Optional[int] = None,
        pgid: Optional[int] = None,
    ) -> dict[str, Any]:
        actual_pid = pid if pid is not None else os.getpid()
        if pgid is None:
            try:
                pgid = os.getpgrp()
            except Exception:
                pgid = actual_pid
        return self.call(
            {
                "op": "heartbeat",
                "run_id": run_id,
                "seq": int(seq),
                "step": step,
                "cost_usd": float(cost_usd),
                "tokens_used": int(tokens_used),
                "pid": int(actual_pid),
                "pgid": int(pgid),
                "ts": time.time(),
            }
        )

    def query_status(self) -> dict[str, Any]:
        return self.call({"op": "status"})

    def audit_append(
        self,
        event_type: str,
        actor: str,
        action: str,
        details: Optional[dict[str, Any]] = None,
        outcome: str = "ok",
        run_id: str = "",
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "audit_append",
                "event_type": event_type,
                "actor": actor,
                "action": action,
                "details": details or {},
                "outcome": outcome,
                "run_id": run_id,
            }
        )

    def audit_anchor(self, log_path: str, seq: int, entry_hash: str) -> dict[str, Any]:
        return self.call(
            {
                "op": "audit_anchor",
                "log_path": os.path.realpath(os.path.abspath(log_path)),
                "seq": int(seq),
                "entry_hash": str(entry_hash),
            }
        )

    def audit_verify(
        self,
        log_path: str,
        checkpoints: list[dict[str, Any]],
        last_seq: int,
        last_hash: str,
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "audit_verify",
                "log_path": os.path.realpath(os.path.abspath(log_path)),
                "checkpoints": checkpoints,
                "last_seq": int(last_seq),
                "last_hash": str(last_hash),
            },
            timeout_override=max(5.0, self.timeout_seconds),
        )

    def promote_candidate(
        self,
        candidate_dir: str,
        target_file: str,
        expected_sha256: str,
        canary_code: Optional[str] = None,
        test_cmd: Optional[list[str]] = None,
        post_flip_check_code: Optional[str] = None,
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "promote",
                "candidate_dir": candidate_dir,
                "target_file": target_file,
                "expected_sha256": expected_sha256,
                "canary_code": canary_code,
                "test_cmd": test_cmd,
                "post_flip_check_code": post_flip_check_code,
            },
            timeout_override=max(timeout_seconds, self.timeout_seconds),
        )


def resolve_supervisor_status(ipc_client: Optional[SupervisorIPCClient] = None) -> tuple[int, dict[str, Any]]:
    """Query supervisor over IPC only; never instantiate Supervisor or read supervisor secrets in core."""
    client = ipc_client or SupervisorIPCClient()
    if not client.configured:
        return 503, {
            "ok": False,
            "reachable": False,
            "status": "supervisor unreachable",
            "error": "RA_ONE_SUPERVISOR_SOCKET is not configured.",
        }
    resp = client.query_status()
    if not resp.get("ok"):
        return 503, {
            "ok": False,
            "reachable": False,
            "status": "supervisor unreachable",
            "error": str(resp.get("error") or "supervisor unreachable"),
        }
    sup_status = resp.get("status") if isinstance(resp.get("status"), dict) else {}
    return 200, {
        "ok": True,
        "reachable": True,
        "status": "online",
        **sup_status,
    }


class SupervisorGuard:
    """Tracks supervisor IPC reachability, enforces grace period fail-closed policy, and checks kill triggers."""

    def __init__(
        self,
        ipc_client: Optional[SupervisorIPCClient] = None,
        *,
        required: Optional[bool] = None,
        grace_seconds: Optional[float] = None,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.ipc_client = ipc_client or SupervisorIPCClient()
        if required is None:
            env_req = os.getenv("RA_ONE_SUPERVISOR_REQUIRED", "true").strip().lower() == "true"
            self.required = env_req and self.ipc_client.configured
        else:
            self.required = bool(required)
        if grace_seconds is None:
            try:
                self.grace_seconds = max(0.0, float(os.getenv("RA_ONE_SUPERVISOR_GRACE_SECONDS", "15")))
            except ValueError:
                self.grace_seconds = 15.0
        else:
            self.grace_seconds = max(0.0, float(grace_seconds))
        self._now = clock_fn or time.monotonic
        self._lock = threading.Lock()
        self.first_failure_ts: Optional[float] = None
        self.last_ok_ts: Optional[float] = None
        self.last_error: str = ""
        self.last_trigger: Optional[str] = None
        self._registered = False

    def record_success(self, trigger: Optional[str] = None) -> None:
        with self._lock:
            self.first_failure_ts = None
            self.last_ok_ts = self._now()
            self.last_error = ""
            if trigger:
                self.last_trigger = trigger

    def record_failure(self, error_msg: str) -> None:
        with self._lock:
            now = self._now()
            if self.first_failure_ts is None:
                self.first_failure_ts = now
            self.last_error = error_msg

    def is_reachable_or_in_grace(self) -> tuple[bool, str]:
        if not self.required:
            return True, ""
        with self._lock:
            if self.first_failure_ts is None:
                return True, ""
            elapsed = self._now() - self.first_failure_ts
            if elapsed < self.grace_seconds:
                return True, ""
            return False, self.last_error or f"supervisor unreachable for {elapsed:.2f}s (grace={self.grace_seconds}s)"

    def send_heartbeat(
        self,
        *,
        run_id: str,
        seq: int,
        step: str = "",
        cost_usd: float = 0.0,
        tokens_used: int = 0,
    ) -> dict[str, Any]:
        if not self.ipc_client.configured:
            if self.required:
                err = "RA_ONE_SUPERVISOR_SOCKET is not configured while supervisor is required."
                self.record_failure(err)
                return {"ok": False, "reachable": False, "error": err}
            return {"ok": True, "skipped": True}

        if not self._registered:
            reg = self.ipc_client.register_worker(run_id=run_id)
            if reg.get("ok"):
                self._registered = True

        resp = self.ipc_client.send_heartbeat(
            run_id=run_id,
            seq=seq,
            step=step,
            cost_usd=cost_usd,
            tokens_used=tokens_used,
        )
        if not resp.get("ok"):
            self.record_failure(str(resp.get("error") or "supervisor unreachable"))
            return resp

        trigger = str(resp["trigger"]) if (resp.get("killed") and resp.get("trigger")) else None
        self.record_success(trigger=trigger)
        return resp

    def check_kill_or_unreachable(self) -> Optional[str]:
        with self._lock:
            if self.last_trigger is not None:
                return self.last_trigger
        ok, err = self.is_reachable_or_in_grace()
        if not ok:
            return f"supervisor_unreachable:{err}"
        return None
