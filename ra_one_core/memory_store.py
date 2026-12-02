import asyncio
import contextlib
import logging
import os
import re
import sqlite3
import time
from typing import Any, Optional

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]


logger = logging.getLogger("ra_one.memory")


class EpisodicMemoryStore:
    """Pillar 5: Continuous Learning episodic memory (ChromaDB semantic + SQLite primary, Supabase optional)."""

    def __init__(self, sqlite_path: str = "data/ra_one_episodic_memory.db") -> None:
        self.sqlite_path = sqlite_path
        self.backend = "sqlite"
        self._chroma_collection: Any = None
        self._init_sqlite()
        self._init_chroma()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.sqlite_path)

    def _init_sqlite(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.sqlite_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS episodic_memory (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_type TEXT NOT NULL,
                        task_summary TEXT NOT NULL,
                        error_signature TEXT NOT NULL,
                        winning_strategy TEXT NOT NULL,
                        outcome TEXT NOT NULL DEFAULT 'success',
                        run_id TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL
                    )
                    """
                )
                cols = {row[1] for row in conn.execute("PRAGMA table_info(episodic_memory)").fetchall()}
                if "outcome" not in cols:
                    conn.execute("ALTER TABLE episodic_memory ADD COLUMN outcome TEXT NOT NULL DEFAULT 'success'")
                if "run_id" not in cols:
                    conn.execute("ALTER TABLE episodic_memory ADD COLUMN run_id TEXT NOT NULL DEFAULT ''")

    def _init_chroma(self) -> None:
        try:
            data_dir = os.path.dirname(os.path.abspath(self.sqlite_path)) or os.path.abspath("data")
            cache_root = os.path.join(data_dir, ".cache")
            chroma_cache = os.path.join(cache_root, "chroma")
            os.makedirs(chroma_cache, exist_ok=True)
            os.environ.setdefault("XDG_CACHE_HOME", cache_root)
            os.environ.setdefault("CHROMA_CACHE_DIR", chroma_cache)

            import chromadb

            chroma_path = os.getenv("RA_ONE_CHROMA_PATH", os.path.join(data_dir, "chroma_memory"))
            os.makedirs(chroma_path, exist_ok=True)
            client = chromadb.PersistentClient(path=chroma_path)
            self._chroma_collection = client.get_or_create_collection(name="ra_one_episodes")
            self.backend = "chromadb"
        except Exception as exc:
            logger.warning("ChromaDB semantic memory unavailable (%s); using SQLite keyword recall.", exc)
            self._chroma_collection = None
            self.backend = "sqlite"

    def status(self) -> dict[str, Any]:
        supabase_configured = bool(os.getenv("SUPABASE_URL", "").strip() and os.getenv("SUPABASE_KEY", "").strip())
        return {
            "backend": "supabase+local" if supabase_configured else self.backend,
            "supabase_configured": supabase_configured,
            "episode_count": self.count(),
        }

    def count(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM episodic_memory").fetchone()
            return int(row[0]) if row else 0

    def list_episodes(self, limit: int = 25, outcome: Optional[str] = None) -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            if outcome in ("success", "failure"):
                rows = conn.execute(
                    """
                    SELECT id, task_type, task_summary, error_signature, winning_strategy, outcome, run_id, created_at
                    FROM episodic_memory
                    WHERE outcome = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (outcome, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, task_type, task_summary, error_signature, winning_strategy, outcome, run_id, created_at
                    FROM episodic_memory
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [
                {
                    "id": r[0],
                    "task_type": r[1],
                    "task_summary": r[2],
                    "error_signature": r[3],
                    "winning_strategy": r[4],
                    "outcome": r[5],
                    "run_id": r[6],
                    "timestamp": r[7],
                }
                for r in rows
            ]

    def list_failures(self, limit: int = 25) -> list[dict[str, Any]]:
        return self.list_episodes(limit=limit, outcome="failure")

    def _get_episode_by_id(self, ep_id: int) -> dict[str, Any] | None:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, task_type, task_summary, error_signature, winning_strategy, outcome, run_id, created_at
                FROM episodic_memory WHERE id = ?
                """,
                (ep_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "id": row[0],
                "task_type": row[1],
                "task_summary": row[2],
                "error_signature": row[3],
                "winning_strategy": row[4],
                "outcome": row[5],
                "run_id": row[6],
                "timestamp": row[7],
            }

    def _record_local_sync(
        self,
        task_type: str,
        task_summary: str,
        error_signature: str,
        winning_strategy: str,
        ts: float,
        outcome: str = "success",
        run_id: str = "",
    ) -> int:
        clean_outcome = "failure" if outcome == "failure" else "success"
        with contextlib.closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO episodic_memory (task_type, task_summary, error_signature, winning_strategy, outcome, run_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (task_type, task_summary[:300], error_signature[:200], winning_strategy[:800], clean_outcome, run_id[:64], ts),
                )
                ep_id = int(cur.lastrowid or 0)

        if self._chroma_collection is not None:
            try:
                doc = f"Outcome: {clean_outcome}\nTask: {task_summary}\nError: {error_signature}\nStrategy: {winning_strategy}"
                self._chroma_collection.upsert(
                    ids=[f"ep_{ep_id}"],
                    documents=[doc],
                    metadatas=[
                        {
                            "task_type": task_type,
                            "error_signature": error_signature[:200],
                            "outcome": clean_outcome,
                            "timestamp": ts,
                        }
                    ],
                )
            except Exception as exc:
                logger.warning("ChromaDB upsert failed for episode %s: %s", ep_id, exc)
        return ep_id

    async def record_episode(
        self,
        task_type: str,
        task_summary: str,
        error_signature: str,
        winning_strategy: str,
        outcome: str = "success",
        run_id: str = "",
    ) -> dict[str, Any]:
        ts = time.time()
        clean_outcome = "failure" if outcome == "failure" else "success"
        ep_id = await asyncio.to_thread(
            self._record_local_sync,
            task_type,
            task_summary,
            error_signature,
            winning_strategy,
            ts,
            clean_outcome,
            run_id,
        )

        supabase_url = os.getenv("SUPABASE_URL", "").strip()
        supabase_key = os.getenv("SUPABASE_KEY", "").strip()
        if httpx is not None and supabase_url and supabase_key:
            try:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    await client.post(
                        supabase_url.rstrip("/") + "/rest/v1/ra_one_episodic_memory",
                        headers={
                            "apikey": supabase_key,
                            "Authorization": f"Bearer {supabase_key}",
                            "Content-Type": "application/json",
                            "Prefer": "return=minimal",
                        },
                        json={
                            "task_type": task_type,
                            "task_summary": task_summary[:300],
                            "error_signature": error_signature[:200],
                            "winning_strategy": winning_strategy[:800],
                        },
                    )
            except Exception as exc:
                logger.warning("Supabase episode sync failed: %s", exc)

        return {
            "id": ep_id,
            "task_type": task_type,
            "task_summary": task_summary[:300],
            "error_signature": error_signature[:200],
            "winning_strategy": winning_strategy[:800],
            "outcome": clean_outcome,
            "run_id": run_id[:64],
            "timestamp": ts,
        }

    def recall(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        stopwords = {
            "the", "and", "for", "with", "that", "this", "from", "into",
            "your", "about", "write", "python", "function", "script", "verify", "test", "using", "only",
        }
        tokens = {t for t in re.findall(r"[a-z0-9_]{2,}", query.lower()) if t not in stopwords}
        episodes = self.list_episodes(limit=100)
        if not episodes:
            return []

        results_by_id: dict[int, tuple[float, dict[str, Any]]] = {}

        if self._chroma_collection is not None and query.strip():
            try:
                total = min(len(episodes), top_k * 2)
                chroma_res = self._chroma_collection.query(query_texts=[query], n_results=max(1, total))
                ids_list = (chroma_res.get("ids") or [[]])[0]
                dists_list = (chroma_res.get("distances") or [[]])[0]
                for idx, raw_id in enumerate(ids_list):
                    if isinstance(raw_id, str) and raw_id.startswith("ep_"):
                        ep_id = int(raw_id[3:])
                        dist = float(dists_list[idx]) if idx < len(dists_list) else 1.0
                        if dist <= 1.25:
                            ep = self._get_episode_by_id(ep_id)
                            if ep is not None:
                                results_by_id[ep_id] = (max(0.1, 2.0 - dist), ep)
            except Exception as exc:
                logger.warning("ChromaDB recall query failed (%s); falling back to SQLite overlap.", exc)

        if tokens:
            for ep in episodes:
                haystack = f"{ep['task_type']} {ep['task_summary']} {ep['error_signature']} {ep['winning_strategy']}".lower()
                ep_tokens = {t for t in re.findall(r"[a-z0-9_]{2,}", haystack) if t not in stopwords}
                overlap = len(tokens & ep_tokens)
                if overlap > 0:
                    ep_id = int(ep.get("id", 0))
                    prev_score = results_by_id[ep_id][0] if ep_id in results_by_id else 0.0
                    results_by_id[ep_id] = (prev_score + float(overlap), ep)

        ranked = sorted(
            results_by_id.values(),
            key=lambda item: (item[0], int(item[1].get("id", 0))),
            reverse=True,
        )
        return [item[1] for item in ranked[:top_k]]

    async def recall_async(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self.recall, query, top_k)
