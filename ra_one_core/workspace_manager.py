import hashlib
import json
import os
import secrets
import shutil
import time
from pathlib import Path
from typing import Any, Optional


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_protected_hud_path(rel_path: str) -> bool:
    parts = [p for p in rel_path.replace("\\", "/").lower().split("/") if p]
    return "ra_one_terminal" in parts


class WorkspaceManager:
    """Manages authorized workspace roots plus recoverable file-mutation journal and undo."""

    def __init__(
        self,
        config_path: Optional[str] = None,
        journal_path: Optional[str] = None,
        trash_dir: Optional[str] = None,
    ) -> None:
        self.config_path = Path(
            config_path or os.getenv("RA_ONE_WORKSPACES_CONFIG", "data/workspaces.json")
        ).expanduser()
        self.journal_path = Path(
            journal_path or str(self.config_path.parent / "undo_journal.jsonl")
        ).expanduser()
        self.trash_dir = Path(
            trash_dir or str(self.config_path.parent / "undo_snapshots")
        ).expanduser()

    def _ensure_dirs(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        self.trash_dir.mkdir(parents=True, exist_ok=True)

    def list_workspaces(self) -> list[dict[str, Any]]:
        if not self.config_path.is_file():
            return []
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            items = data.get("workspaces", []) if isinstance(data, dict) else []
            return [x for x in items if isinstance(x, dict) and x.get("path")]
        except Exception:
            return []

    def add_workspace(self, path: str, label: str = "") -> dict[str, Any]:
        self._ensure_dirs()
        resolved = os.path.realpath(os.path.abspath(path))
        if not os.path.isdir(resolved):
            return {"ok": False, "error": f"Workspace directory does not exist: {path}"}
        # Never authorize the protected frontend directory as a writable agent workspace
        if os.path.basename(resolved).lower() == "ra_one_terminal":
            return {"ok": False, "error": "Refusing to authorize protected HUD directory 'ra_one_terminal'."}

        items = self.list_workspaces()
        if any(os.path.realpath(w["path"]) == resolved for w in items):
            return {"ok": True, "added": False, "path": resolved, "workspaces": items}

        items.append(
            {
                "path": resolved,
                "label": label or os.path.basename(resolved),
                "added_at": time.time(),
            }
        )
        self.config_path.write_text(json.dumps({"workspaces": items}, indent=2), encoding="utf-8")
        return {"ok": True, "added": True, "path": resolved, "workspaces": items}

    def is_authorized(self, candidate_path: str, extra_roots: Optional[list[str]] = None) -> bool:
        target = Path(os.path.realpath(os.path.abspath(candidate_path)))
        if is_protected_hud_path(str(target)):
            return False
        roots = [Path(os.path.realpath(w["path"])) for w in self.list_workspaces()]
        for r in extra_roots or []:
            roots.append(Path(os.path.realpath(os.path.abspath(r))))
        for root in roots:
            try:
                if os.path.commonpath([str(root), str(target)]) == str(root):
                    return True
            except ValueError as exc:
                _ = exc
                continue
        return False

    def snapshot_before_write(self, target_path: str, op: str = "write") -> dict[str, Any]:
        """Backup existing file (if present) before modifying/deleting so raone undo can restore it."""
        self._ensure_dirs()
        target = Path(os.path.realpath(os.path.abspath(target_path)))
        entry_id = f"undo_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
        existed = target.is_file()
        backup_path = ""
        sha_before = ""
        if existed:
            sha_before = _sha256_file(target)
            backup_file = self.trash_dir / f"{entry_id}_{target.name}"
            shutil.copy2(target, backup_file)
            backup_path = str(backup_file)
        return {
            "id": entry_id,
            "ts": time.time(),
            "op": op,
            "path": str(target),
            "existed": existed,
            "backup_path": backup_path,
            "sha256_before": sha_before,
            "sha256_after": "",
            "undone": False,
        }

    def commit_journal_entry(self, entry: dict[str, Any], target_path_after: Optional[str] = None) -> dict[str, Any]:
        self._ensure_dirs()
        dest = Path(os.path.realpath(os.path.abspath(target_path_after or entry["path"])))
        if dest.is_file():
            entry["sha256_after"] = _sha256_file(dest)
        entry["path_after"] = str(dest)
        with self.journal_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def read_journal(self, include_undone: bool = True) -> list[dict[str, Any]]:
        if not self.journal_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        for raw in self.journal_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s:
                continue
            try:
                item = json.loads(s)
                if isinstance(item, dict) and (include_undone or not item.get("undone")):
                    entries.append(item)
            except json.JSONDecodeError as exc:
                _ = exc
                continue
        return entries

    def _rewrite_journal(self, entries: list[dict[str, Any]]) -> None:
        self._ensure_dirs()
        tmp = self.journal_path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            for item in entries:
                f.write(json.dumps(item) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.journal_path)

    def undo(self, count: int = 1, entry_id: Optional[str] = None) -> dict[str, Any]:
        entries = self.read_journal(include_undone=True)
        if not entries:
            return {"ok": False, "reverted": [], "error": "Undo journal is empty."}

        reverted: list[dict[str, Any]] = []
        remaining = max(1, int(count))

        for idx in range(len(entries) - 1, -1, -1):
            item = entries[idx]
            if item.get("undone"):
                continue
            if entry_id and item.get("id") != entry_id:
                continue

            orig_path = Path(item["path"])
            after_path = Path(item.get("path_after") or item["path"])
            op = item.get("op", "write")
            backup_path = Path(item["backup_path"]) if item.get("backup_path") else None

            if op == "move" and after_path != orig_path and after_path.exists():
                orig_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(after_path), str(orig_path))
            elif item.get("existed") and backup_path and backup_path.is_file():
                orig_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(backup_path, orig_path)
            elif not item.get("existed"):
                if orig_path.is_file():
                    orig_path.unlink()

            item["undone"] = True
            item["undone_at"] = time.time()
            reverted.append({"id": item["id"], "op": op, "path": str(orig_path)})
            remaining -= 1
            if entry_id or remaining <= 0:
                break

        if not reverted:
            return {"ok": False, "reverted": [], "error": "No matching active journal entries to undo."}

        self._rewrite_journal(entries)
        return {"ok": True, "reverted": reverted, "count": len(reverted)}
