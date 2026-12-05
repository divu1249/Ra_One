import contextlib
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
        *,
        max_connections: int = 32,
        read_timeout_seconds: float = 1.0,
        max_request_bytes: int = 1_048_576,
    ) -> None:
        self.socket_path = socket_path
        self.handler = handler
        self.allowed_uids = allowed_uids
        self.max_connections = max(1, int(max_connections))
        self.read_timeout_seconds = max(0.05, float(read_timeout_seconds))
        self.max_request_bytes = max(1024, int(max_request_bytes))
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._conn_sem = threading.BoundedSemaphore(self.max_connections)
        self._active_threads: set[threading.Thread] = set()
        self._threads_lock = threading.Lock()

    def start(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.socket_path))
        os.makedirs(parent, exist_ok=True)
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.socket_path)
        with contextlib.suppress(OSError):
            os.chmod(self.socket_path, 0o660)
        raw_gid = os.getenv("RA_ONE_IPC_GID", "").strip()
        if raw_gid.isdigit():
            with contextlib.suppress(OSError):
                os.chown(self.socket_path, -1, int(raw_gid))
        srv.listen(max(64, self.max_connections * 2))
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
            except TimeoutError as exc:
                _ = exc
                continue
            except OSError:
                break

            if not self._conn_sem.acquire(blocking=False):
                with conn:
                    with contextlib.suppress(OSError):
                        conn.settimeout(0.05)
                        conn.sendall(
                            (json.dumps({"ok": False, "error": "Supervisor IPC connection limit exceeded"}) + "\n").encode("utf-8")
                        )
                continue

            worker = threading.Thread(
                target=self._handle_client_conn,
                args=(conn,),
                daemon=True,
                name="raone-sup-ipc-worker",
            )
            with self._threads_lock:
                self._active_threads.add(worker)
            try:
                worker.start()
            except Exception:
                with self._threads_lock:
                    self._active_threads.discard(worker)
                self._conn_sem.release()
                with contextlib.suppress(OSError):
                    conn.close()

    def _read_request_line(self, conn: socket.socket) -> tuple[bool, bytes, str]:
        deadline = time.monotonic() + self.read_timeout_seconds
        chunks: list[bytes] = []
        total_bytes = 0
        while not self._stop_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False, b"", "Supervisor IPC read timeout"
            conn.settimeout(max(0.02, min(0.25, remaining)))
            try:
                chunk = conn.recv(8192)
            except TimeoutError:
                if time.monotonic() >= deadline:
                    return False, b"", "Supervisor IPC read timeout"
                continue
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > self.max_request_bytes and b"\n" not in chunk:
                return False, b"", "Supervisor IPC request exceeds max size"
            chunks.append(chunk)
            if b"\n" in chunk:
                break
            if total_bytes >= self.max_request_bytes:
                return False, b"", "Supervisor IPC request exceeds max size"
        raw = b"".join(chunks)
        first_line = raw.split(b"\n", 1)[0]
        if len(first_line) > self.max_request_bytes:
            return False, b"", "Supervisor IPC request exceeds max size"
        return True, first_line, ""

    def _handle_client_conn(self, conn: socket.socket) -> None:
        try:
            with conn:
                try:
                    peer = _extract_peer_cred(conn)
                    if self.allowed_uids is not None and peer is not None and peer["uid"] not in self.allowed_uids:
                        with contextlib.suppress(OSError):
                            conn.settimeout(0.25)
                            conn.sendall(
                                (json.dumps({"ok": False, "error": f"Unauthorized peer uid {peer['uid']}"}) + "\n").encode("utf-8")
                            )
                        return

                    ok_read, raw_line, read_err = self._read_request_line(conn)
                    if not ok_read:
                        resp: dict[str, Any] = {"ok": False, "error": read_err}
                    else:
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        req = json.loads(line) if line else {}
                        if not isinstance(req, dict):
                            resp = {"ok": False, "error": "Invalid IPC request"}
                        else:
                            if peer is not None:
                                req = {**req, "_peer_cred": peer}
                            resp = self.handler(req)
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                with contextlib.suppress(OSError):
                    conn.settimeout(0.5)
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        finally:
            with self._threads_lock:
                self._active_threads.discard(threading.current_thread())
            self._conn_sem.release()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        with self._threads_lock:
            workers = list(self._active_threads)
        deadline = time.monotonic() + 1.0
        for worker in workers:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            worker.join(timeout=rem)
        if os.path.exists(self.socket_path):
            with contextlib.suppress(OSError):
                os.unlink(self.socket_path)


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
    ) -> dict[str, Any]:
        actual_pid = pid if pid is not None else os.getpid()
        return self.call(
            {
                "op": "register_pid",
                "run_id": run_id,
                "pid": int(actual_pid),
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
    ) -> dict[str, Any]:
        actual_pid = pid if pid is not None else os.getpid()
        return self.call(
            {
                "op": "heartbeat",
                "run_id": run_id,
                "seq": int(seq),
                "step": step,
                "cost_usd": float(cost_usd),
                "tokens_used": int(tokens_used),
                "pid": int(actual_pid),
                "ts": time.time(),
            }
        )

    def report_gateway_usage(
        self,
        *,
        run_id: str,
        cost_usd: float,
        tokens_used: int,
        provider: str = "",
        model: str = "",
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "gateway_usage",
                "run_id": run_id,
                "cost_usd": float(cost_usd),
                "tokens_used": int(tokens_used),
                "provider": provider,
                "model": model,
                "ts": time.time(),
            }
        )

    def allow_run(self, run_id: str = "") -> dict[str, Any]:
        return self.call({"op": "allow_run", "run_id": run_id})

    def reset_signed(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call({"op": "reset", "payload": payload})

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
        *,
        mutation_id: str = "",
        approval_token: str = "",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "promote",
                "mutation_id": mutation_id,
                "candidate_dir": candidate_dir,
                "target_file": target_file,
                "expected_sha256": expected_sha256,
                "approval_token": approval_token,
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
        "status": "killed" if sup_status.get("killed") else "online",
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

    def check_run_allowed(self, run_id: str = "") -> tuple[bool, str]:
        """Refuse start or auto-resume if supervisor has an active kill latch or reset_required flag."""
        if not self.ipc_client.configured:
            if self.required:
                err = "RA_ONE_SUPERVISOR_SOCKET is not configured while supervisor is required."
                self.record_failure(err)
                return False, f"supervisor_unreachable:{err}"
            return True, ""

        resp = self.ipc_client.allow_run(run_id=run_id)
        if resp.get("killed") or resp.get("reset_required"):
            reason = str(resp.get("reason") or resp.get("trigger") or resp.get("error") or "supervisor_killed")
            self.record_success(trigger=reason)
            return False, f"supervisor_killed:{reason}"
        if not resp.get("ok"):
            if resp.get("reachable") is False:
                err = str(resp.get("error") or "supervisor unreachable")
                self.record_failure(err)
                ok_grace, grace_err = self.is_reachable_or_in_grace()
                if not ok_grace:
                    return False, f"supervisor_unreachable:{grace_err}"
                return True, ""
            reason = str(resp.get("reason") or resp.get("error") or "run_denied")
            return False, f"supervisor_killed:{reason}"
        self.record_success()
        return True, ""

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
            elif reg.get("killed") or reg.get("reset_required"):
                trig = str(reg.get("trigger") or "supervisor_killed")
                self.record_success(trigger=trig)
                return reg

        resp = self.ipc_client.send_heartbeat(
            run_id=run_id,
            seq=seq,
            step=step,
            cost_usd=cost_usd,
            tokens_used=tokens_used,
        )
        if resp.get("killed") or resp.get("reset_required"):
            trig = str(resp.get("trigger") or resp.get("error") or "supervisor_killed")
            self.record_success(trigger=trig)
            return resp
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
