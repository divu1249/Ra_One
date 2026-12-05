import json
import os
import shlex
import socket
import sys
import threading
from typing import Any, Optional

from audit_log import AuditLogger
from checkpoint_store import CheckpointStore
from media import MediaEngine
from profiles import get_active_profile, probe_hardware, profile_to_dict, recommend_profile
from skills_registry import FilesOrganizerEngine, SkillsRegistry
from workspace_manager import WorkspaceManager


class OperatorService:
    """Pillar 10 persistent non-HUD local operator interface (CLI/REPL & Unix socket commands)."""

    def __init__(
        self,
        workdir: str = ".",
        db_path: str = "data/ra_one_checkpoints.db",
        supervisor_dir: str = "data/supervisor",
        audit_path: Optional[str] = None,
    ) -> None:
        self.workdir = os.path.realpath(os.path.abspath(workdir))
        self.db_path = db_path
        self.supervisor_dir = supervisor_dir
        self.audit_path = audit_path or os.path.join(os.path.dirname(os.path.abspath(db_path)), "audit_log.jsonl")
        self.registry = SkillsRegistry()
        self.workspace_manager = WorkspaceManager(
            config_path=os.path.join(self.workdir, "data", "workspaces.json"),
            journal_path=os.path.join(self.workdir, "data", "undo_journal.jsonl"),
            trash_dir=os.path.join(self.workdir, "data", "undo_snapshots"),
        )
        self.organizer = FilesOrganizerEngine(
            workspace_manager=self.workspace_manager,
            audit_logger=AuditLogger(self.audit_path),
        )
        self.media = MediaEngine(workdir=self.workdir)

    def handle_command(self, raw_line: str) -> dict[str, Any]:
        line = (raw_line or "").strip()
        if not line:
            return {"ok": True, "command": "noop"}
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            return {"ok": False, "error": f"Parse error: {exc}"}
        cmd = tokens[0].lower()
        rest = tokens[1:]

        if cmd in ("help", "?"):
            return {
                "ok": True,
                "commands": [
                    "skills list",
                    "skills route <task...>",
                    "skills eval [skill]",
                    "organize preview <dir>",
                    "organize apply <dir> [--confirm]",
                    "undo [count]",
                    "media inspect <path>",
                    "audit verify",
                    "doctor",
                    "status",
                    "quit",
                ],
            }

        if cmd == "quit" or cmd == "exit":
            return {"ok": True, "quit": True}

        if cmd == "skills":
            sub = rest[0].lower() if rest else "list"
            if sub == "list":
                return {"ok": True, **self.registry.validate_all()}
            if sub == "route":
                task = " ".join(rest[1:])
                pack = self.registry.route_task(task)
                return {"ok": pack is not None, "skill": pack.name if pack else None, "domain": pack.domain if pack else None}
            if sub == "eval":
                target = rest[1] if len(rest) > 1 else None
                return self.registry.evaluate_packs(skill_name=target)
            return {"ok": False, "error": f"Unknown skills subcommand: {sub}"}

        if cmd == "organize":
            if len(rest) < 2:
                return {"ok": False, "error": "Usage: organize <preview|apply> <dir> [--confirm]"}
            sub, target_dir = rest[0].lower(), rest[1]
            plan = self.organizer.preview_plan(target_dir)
            if sub == "preview":
                return plan
            if sub == "apply":
                confirmed = "--confirm" in rest[2:]
                return self.organizer.apply_plan(plan, confirmed=confirmed, extra_roots=[self.workdir])
            return {"ok": False, "error": f"Unknown organize subcommand: {sub}"}

        if cmd == "undo":
            cnt = int(rest[0]) if rest and rest[0].isdigit() else 1
            return self.workspace_manager.undo(count=cnt)

        if cmd == "media" and rest and rest[0].lower() == "inspect" and len(rest) >= 2:
            try:
                return self.media.inspect_file(rest[1])
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if cmd == "audit" and rest and rest[0].lower() == "verify":
            return AuditLogger(self.audit_path).verify_chain()

        if cmd == "doctor":
            hw = probe_hardware(workdir=self.workdir, probe_local_ollama=False)
            rec = recommend_profile(hw)
            active = get_active_profile(hw)
            return {
                "ok": True,
                "hardware": hw.to_dict(),
                "recommended_profile": profile_to_dict(rec),
                "active_profile": profile_to_dict(active),
            }

        if cmd == "status":
            ckpt = CheckpointStore(db_path=self.db_path)
            return {
                "ok": True,
                "recent_runs": ckpt.list_runs(limit=10),
                "audit_summary": AuditLogger(self.audit_path).summarize(),
            }

        return {"ok": False, "error": f"Unknown operator command '{cmd}'. Type 'help'."}

    def run_repl(self, stdin=None, stdout=None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw in inp:
            res = self.handle_command(raw)
            out.write(json.dumps(res) + "\n")
            out.flush()
            if res.get("quit"):
                break
        return 0

    def serve_unix_socket(self, socket_path: str, stop_event: Optional[threading.Event] = None) -> None:
        sock_abs = os.path.abspath(socket_path)
        os.makedirs(os.path.dirname(sock_abs), exist_ok=True)
        if os.path.exists(sock_abs):
            os.remove(sock_abs)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_abs)
        os.chmod(sock_abs, 0o600)
        srv.listen(8)
        srv.settimeout(0.25)
        try:
            while stop_event is None or not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError as exc:
                    _ = exc
                    continue
                with conn:
                    raw = conn.recv(65536).decode("utf-8", errors="replace")
                    res = self.handle_command(raw)
                    conn.sendall((json.dumps(res) + "\n").encode("utf-8"))
                    if res.get("quit"):
                        break
        finally:
            srv.close()
            if os.path.exists(sock_abs):
                os.remove(sock_abs)
