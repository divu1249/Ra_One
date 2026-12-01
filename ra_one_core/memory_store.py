import os
import re
import sqlite3
import time
from typing import Any

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]


class EpisodicMemoryStore:
    """Pillar 5: Continuous Learning episodic memory (ChromaDB semantic + SQLite primary, Supabase optional)."""

    def __init__(self, sqlite_path: str = "data/ra_one_episodic_memory.db") -> None:
        self.sqlite_path = sqlite_path
        self.backend = "sqlite"
        self._chroma_collection: Any = None
        self._init_sqlite()
        self._init_chroma()

    def _init_sqlite(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.sqlite_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS episodic_memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_type TEXT NOT NULL,
                    task_summary TEXT NOT NULL,
                    error_signature TEXT NOT NULL,
                    winning_strategy TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def _init_chroma(self) -> None:
        try:
            import chromadb

            chroma_path = os.getenv("RA_ONE_CHROMA_PATH", "data/chroma_memory")
            os.makedirs(chroma_path, exist_ok=True)
            client = chromadb.PersistentClient(path=chroma_path)
            self._chroma_collection = client.get_or_create_collection(name="ra_one_episodes")
            self.backend = "chromadb"
        except Exception:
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
        with sqlite3.connect(self.sqlite_path) as conn:
            row = conn.execute("SELECT COUNT(*) FROM episodic_memory").fetchone()
            return int(row[0]) if row else 0

    def list_episodes(self, limit: int = 25) -> list[dict[str, Any]]:
        with sqlite3.connect(self.sqlite_path) as conn:
            rows = conn.execute(
                """
                SELECT id, task_type, task_summary, error_signature, winning_strategy, created_at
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
                    "timestamp": r[5],
                }
                for r in rows
            ]

    def _get_episode_by_id(self, ep_id: int) -> dict[str, Any] | None:
        with sqlite3.connect(self.sqlite_path) as conn:
            row = conn.execute(
                """
                SELECT id, task_type, task_summary, error_signature, winning_strategy, created_at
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
                "timestamp": row[5],
            }

    async def record_episode(
        self,
        task_type: str,
        task_summary: str,
        error_signature: str,
        winning_strategy: str,
    ) -> dict[str, Any]:
        ts = time.time()
        with sqlite3.connect(self.sqlite_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO episodic_memory (task_type, task_summary, error_signature, winning_strategy, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (task_type, task_summary[:300], error_signature[:200], winning_strategy[:800], ts),
            )
            conn.commit()
            ep_id = int(cur.lastrowid or 0)

        if self._chroma_collection is not None:
            try:
                doc = f"Task: {task_summary}\nError: {error_signature}\nStrategy: {winning_strategy}"
                self._chroma_collection.upsert(
                    ids=[f"ep_{ep_id}"],
                    documents=[doc],
                    metadatas=[
                        {
                            "task_type": task_type,
                            "error_signature": error_signature[:200],
                            "timestamp": ts,
                        }
                    ],
                )
            except Exception:
                pass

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
            except Exception:
                pass

        return {
            "id": ep_id,
            "task_type": task_type,
            "task_summary": task_summary[:300],
            "error_signature": error_signature[:200],
            "winning_strategy": winning_strategy[:800],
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

        # Semantic recall from ChromaDB when available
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
            except Exception:
                pass

        # Keyword overlap recall from SQLite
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
