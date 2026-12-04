import contextlib
import difflib
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from typing import Any, Optional


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


class ArtifactStore:
    """Content-addressed artifact store emitting compact pointer IDs to keep prompt contexts lean."""

    def __init__(self, artifacts_dir: str = "data/artifacts") -> None:
        self.artifacts_dir = os.path.abspath(artifacts_dir)

    def put(self, content: str, kind: str = "text", label: str = "") -> dict[str, Any]:
        raw = str(content or "")
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
        artifact_id = f"art_{digest[:12]}"
        os.makedirs(self.artifacts_dir, exist_ok=True)
        blob_path = os.path.join(self.artifacts_dir, f"{artifact_id}.txt")
        meta_path = os.path.join(self.artifacts_dir, f"{artifact_id}.json")
        if not os.path.exists(blob_path):
            self._atomic_write(blob_path, raw)
        meta = {
            "artifact_id": artifact_id,
            "sha256": digest,
            "kind": kind[:40],
            "label": label[:120],
            "bytes": len(raw.encode("utf-8", errors="replace")),
            "lines": raw.count("\n") + (1 if raw else 0),
            "tokens_estimated": estimate_tokens(raw),
            "created_at": time.time(),
        }
        self._atomic_write(meta_path, json.dumps(meta, indent=2))
        return meta

    def get(self, artifact_id: str) -> Optional[str]:
        clean = os.path.basename(str(artifact_id or "").strip())
        if not clean.startswith("art_"):
            return None
        blob_path = os.path.join(self.artifacts_dir, f"{clean}.txt")
        if not os.path.isfile(blob_path):
            return None
        with open(blob_path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()

    def exists(self, artifact_id: str) -> bool:
        clean = os.path.basename(str(artifact_id or "").strip())
        if not clean.startswith("art_"):
            return False
        return os.path.isfile(os.path.join(self.artifacts_dir, f"{clean}.txt"))

    def pointer_summary(self, artifact_id: str, preview_chars: int = 240) -> str:
        content = self.get(artifact_id)
        if content is None:
            return f"[missing artifact {artifact_id}]"
        preview = " ".join(content[:preview_chars].split())
        return f"[artifact:{artifact_id} len={len(content)} preview={preview}]"

    @staticmethod
    def _atomic_write(dest: str, content: str) -> None:
        parent = os.path.dirname(dest)
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".tmp_art_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
            os.replace(tmp, dest)
        except Exception:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            raise


class ContextBudgetBuilder:
    """Builds token-capped prompts using diff-only patches and targeted line ranges instead of whole files."""

    def __init__(self, max_prompt_tokens: int = 3200) -> None:
        self.max_prompt_tokens = max(200, int(max_prompt_tokens))

    @staticmethod
    def extract_line_range(text: str, start_line: int = 1, end_line: int = 80) -> str:
        lines = text.splitlines()
        s = max(1, int(start_line))
        e = max(s, int(end_line))
        selected = lines[s - 1 : e]
        return "\n".join(f"{idx}: {line}" for idx, line in enumerate(selected, start=s))

    @staticmethod
    def extract_diff(old_text: str, new_text: str, path: str = "file") -> str:
        diff = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                n=2,
            )
        )
        return diff or "(no diff)"

    def build(self, sections: list[tuple[str, str, int]]) -> str:
        """sections: list of (label, content, priority) where smaller priority number is kept first."""
        max_chars = self.max_prompt_tokens * 4
        ordered = sorted(sections, key=lambda item: item[2])
        kept: list[str] = []
        used = 0
        for label, content, _prio in ordered:
            clean = (content or "").strip()
            if not clean:
                continue
            block = f"{label}:\n{clean}"
            if used + len(block) + 2 <= max_chars:
                kept.append(block)
                used += len(block) + 2
            else:
                remaining = max_chars - used - len(label) - 24
                if remaining > 40:
                    kept.append(f"{label}:\n{clean[:remaining]}...[truncated]")
                    used = max_chars
                break
        return "\n\n".join(kept)


class ResponseToolCache:
    """Deterministic SQLite/memory TTL cache for deterministic reads, web hits, and tool results."""

    def __init__(self, db_path: Optional[str] = None, default_ttl_seconds: float = 300.0) -> None:
        self.db_path = db_path
        self.default_ttl_seconds = max(1.0, float(default_ttl_seconds))
        self._mem: dict[str, tuple[float, Any]] = {}
        if self.db_path:
            self._init_db()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        assert self.db_path is not None
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tool_cache (
                        cache_key TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL DEFAULT 'default',
                        value_json TEXT NOT NULL,
                        expires_at REAL NOT NULL
                    )
                    """
                )

    @staticmethod
    def make_key(namespace: str, payload: Any) -> str:
        raw = json.dumps(payload, sort_keys=True, default=str)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
        return f"{namespace}:{digest}"

    def get(self, key: str) -> Optional[Any]:
        now = time.time()
        mem_hit = self._mem.get(key)
        if mem_hit is not None:
            exp, val = mem_hit
            if exp >= now:
                return val
            self._mem.pop(key, None)
        if not self.db_path:
            return None
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT value_json, expires_at FROM tool_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            if float(row[1]) < now:
                with conn:
                    conn.execute("DELETE FROM tool_cache WHERE cache_key = ?", (key,))
                return None
            val = json.loads(row[0])
            self._mem[key] = (float(row[1]), val)
            return val

    def set(self, key: str, value: Any, ttl_seconds: Optional[float] = None, namespace: str = "default") -> None:
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(0.1, float(ttl_seconds))
        exp = time.time() + ttl
        self._mem[key] = (exp, value)
        if self.db_path:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO tool_cache (cache_key, namespace, value_json, expires_at) VALUES (?, ?, ?, ?)",
                        (key, namespace, json.dumps(value), exp),
                    )

    def invalidate(self, namespace_or_prefix: str) -> None:
        for k in list(self._mem.keys()):
            if k.startswith(namespace_or_prefix):
                self._mem.pop(k, None)
        if self.db_path:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        "DELETE FROM tool_cache WHERE namespace = ? OR cache_key LIKE ?",
                        (namespace_or_prefix, f"{namespace_or_prefix}%"),
                    )


class SkillCostTracker:
    """Tracks per-task and per-skill token and USD cost accounting."""

    def __init__(self) -> None:
        self.by_task: dict[str, dict[str, Any]] = {}
        self.by_skill: dict[str, dict[str, Any]] = {}

    def record(self, *, run_id: str, skill: str, tokens: int, cost_usd: float) -> None:
        tok = max(0, int(tokens))
        cst = max(0.0, float(cost_usd))
        if run_id:
            t_rec = self.by_task.setdefault(run_id, {"tokens": 0, "cost_usd": 0.0, "calls": 0, "skill": skill or "general"})
            t_rec["tokens"] += tok
            t_rec["cost_usd"] = round(t_rec["cost_usd"] + cst, 6)
            t_rec["calls"] += 1
        sk = (skill or "general").strip() or "general"
        s_rec = self.by_skill.setdefault(sk, {"tokens": 0, "cost_usd": 0.0, "calls": 0})
        s_rec["tokens"] += tok
        s_rec["cost_usd"] = round(s_rec["cost_usd"] + cst, 6)
        s_rec["calls"] += 1

    def summary(self) -> dict[str, Any]:
        return {
            "by_task": dict(self.by_task),
            "by_skill": dict(self.by_skill),
        }
