import json
import os
import socket
import threading
import time
from typing import Any, Callable, Optional


class SupervisorIPCServer:
    """Unix-domain-socket IPC server owned by external Supervisor process (D2 isolation)."""

    def __init__(
        self,
        socket_path: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self.socket_path = socket_path
        self.handler = handler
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
        srv.listen(16)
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
                    conn.settimeout(2.0)
                    raw = b""
                    while len(raw) < 65536:
                        chunk = conn.recv(4096)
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
    """Client used by agent process to report heartbeats and query supervisor status without supervisor secrets."""

    def __init__(self, socket_path: Optional[str] = None, timeout_seconds: float = 2.0) -> None:
        self.socket_path = (socket_path or os.getenv("RA_ONE_SUPERVISOR_SOCKET", "")).strip()
        self.timeout_seconds = max(0.2, float(timeout_seconds))

    @property
    def configured(self) -> bool:
        return bool(self.socket_path and os.path.exists(self.socket_path))

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.socket_path:
            return {"ok": False, "error": "RA_ONE_SUPERVISOR_SOCKET is not configured."}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
            cli.settimeout(self.timeout_seconds)
            cli.connect(self.socket_path)
            cli.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                data = cli.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else {"ok": False, "error": "Empty IPC response"}

    def send_heartbeat(
        self,
        run_id: str,
        seq: int,
        step: str = "",
        cost_usd: float = 0.0,
        tokens_used: int = 0,
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "heartbeat",
                "run_id": run_id,
                "seq": int(seq),
                "step": step,
                "cost_usd": float(cost_usd),
                "tokens_used": int(tokens_used),
                "ts": time.time(),
            }
        )

    def query_status(self) -> dict[str, Any]:
        return self.call({"op": "status"})
