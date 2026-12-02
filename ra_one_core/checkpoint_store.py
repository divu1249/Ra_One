import contextlib
import json
import os
import secrets
import sqlite3
import time
from typing import Any, Optional


OUTCOME_EXIT_CODES: dict[str, int] = {
    "done": 0,
    "blocked": 2,
    "budget": 3,
    "killed": 4,
}


def resolve_exit_code(outcome: str, kill_reason: str = "") -> int:
    if outcome == "done":
        return 0
    if outcome == "blocked":
        return 2
    if outcome == "killed":
        lower = kill_reason.lower()
        if "budget" in lower or "iteration" in lower or "token" in lower or "wall-clock" in lower or "usd" in lower:
            return 3
        return 4
    return 1


class CheckpointStore:
    """SQLite-backed working state checkpoints & structured run logs for crash-resumable execution."""

    def __init__(self, db_path: str = "data/ra_one_checkpoints.db") -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        run_id TEXT PRIMARY KEY,
                        task TEXT NOT NULL,
                        acceptance_json TEXT NOT NULL DEFAULT '{}',
                        policy_json TEXT NOT NULL DEFAULT '{}',
                        budgets_json TEXT NOT NULL DEFAULT '{}',
                        state_json TEXT NOT NULL DEFAULT '{}',
                        status TEXT NOT NULL DEFAULT 'running',
                        outcome TEXT NOT NULL DEFAULT 'running',
                        confidence TEXT NOT NULL DEFAULT 'high',
                        exit_code INTEGER NOT NULL DEFAULT 0,
                        kill_reason TEXT NOT NULL DEFAULT '',
                        iteration_count INTEGER NOT NULL DEFAULT 0,
                        tokens_used INTEGER NOT NULL DEFAULT 0,
                        cost_usd REAL NOT NULL DEFAULT 0.0,
                        started_wall_ts REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS run_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id TEXT NOT NULL,
                        ts REAL NOT NULL,
                        event_type TEXT NOT NULL,
                        content TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_run_logs_run_id ON run_logs (run_id, id)")

    @staticmethod
    def new_run_id() -> str:
        return f"run_{int(time.time() * 1000)}_{secrets.token_hex(3)}"

    def create_run(
        self,
        task: str,
        acceptance: Optional[dict[str, Any]] = None,
        policy: Optional[dict[str, Any]] = None,
        budgets: Optional[dict[str, Any]] = None,
        initial_state: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
    ) -> str:
        rid = run_id or self.new_run_id()
        now = time.time()
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO runs (
                        run_id, task, acceptance_json, policy_json, budgets_json, state_json,
                        status, outcome, confidence, exit_code, kill_reason,
                        iteration_count, tokens_used, cost_usd, started_wall_ts, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'running', 'running', 'high', 0, '', ?, ?, ?, ?, ?)
                    """,
                    (
                        rid,
                        task,
                        json.dumps(acceptance or {}),
                        json.dumps(policy or {}),
                        json.dumps(budgets or {}),
                        json.dumps(initial_state or {}),
                        int((initial_state or {}).get("iteration_count", 0)),
                        int((initial_state or {}).get("tokens_used", 0)),
                        float((initial_state or {}).get("cost_usd", 0.0)),
                        now,
                        now,
                    ),
                )
        return rid

    def save_checkpoint(self, run_id: str, state: dict[str, Any]) -> None:
        now = time.time()
        serializable = dict(state)
        serializable.pop("started_at", None)  # monotonic clock isn't cross-process; elapsed_seconds is saved
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE runs
                    SET state_json = ?,
                        status = ?,
                        iteration_count = ?,
                        tokens_used = ?,
                        cost_usd = ?,
                        confidence = ?,
                        kill_reason = ?,
                        updated_at = ?
                    WHERE run_id = ?
                    """,
                    (
                        json.dumps(serializable),
                        str(state.get("status", "running")),
                        int(state.get("iteration_count", 0)),
                        int(state.get("tokens_used", 0)),
                        float(state.get("cost_usd", 0.0)),
                        str(state.get("confidence", "high")),
                        str(state.get("halt_reason", "")),
                        now,
                        run_id,
                    ),
                )

    def finish_run(
        self,
        run_id: str,
        outcome: str,
        confidence: str = "high",
        kill_reason: str = "",
        state: Optional[dict[str, Any]] = None,
    ) -> int:
        exit_code = resolve_exit_code(outcome, kill_reason)
        now = time.time()
        with contextlib.closing(self._connect()) as conn:
            with conn:
                if state is not None:
                    serializable = dict(state)
                    serializable.pop("started_at", None)
                    conn.execute(
                        """
                        UPDATE runs
                        SET state_json = ?,
                            status = ?,
                            outcome = ?,
                            confidence = ?,
                            exit_code = ?,
                            kill_reason = ?,
                            iteration_count = ?,
                            tokens_used = ?,
                            cost_usd = ?,
                            updated_at = ?
                        WHERE run_id = ?
                        """,
                        (
                            json.dumps(serializable),
                            str(state.get("status", outcome)),
                            outcome,
                            confidence,
                            exit_code,
                            kill_reason[:500],
                            int(state.get("iteration_count", 0)),
                            int(state.get("tokens_used", 0)),
                            float(state.get("cost_usd", 0.0)),
                            now,
                            run_id,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE runs
                        SET status = ?, outcome = ?, confidence = ?, exit_code = ?, kill_reason = ?, updated_at = ?
                        WHERE run_id = ?
                        """,
                        (outcome, outcome, confidence, exit_code, kill_reason[:500], now, run_id),
                    )
        return exit_code

    def load_checkpoint(self, run_id: str) -> Optional[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT run_id, task, acceptance_json, policy_json, budgets_json, state_json,
                       status, outcome, confidence, exit_code, kill_reason,
                       iteration_count, tokens_used, cost_usd, started_wall_ts, updated_at
                FROM runs WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "run_id": row[0],
                "task": row[1],
                "acceptance": json.loads(row[2] or "{}"),
                "policy": json.loads(row[3] or "{}"),
                "budgets": json.loads(row[4] or "{}"),
                "state": json.loads(row[5] or "{}"),
                "status": row[6],
                "outcome": row[7],
                "confidence": row[8],
                "exit_code": row[9],
                "kill_reason": row[10],
                "iteration_count": row[11],
                "tokens_used": row[12],
                "cost_usd": row[13],
                "started_wall_ts": row[14],
                "updated_at": row[15],
            }

    def list_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT run_id, task, status, outcome, confidence, exit_code, kill_reason,
                       iteration_count, tokens_used, cost_usd, started_wall_ts, updated_at
                FROM runs ORDER BY updated_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "run_id": r[0],
                    "task": r[1],
                    "status": r[2],
                    "outcome": r[3],
                    "confidence": r[4],
                    "exit_code": r[5],
                    "kill_reason": r[6],
                    "iteration_count": r[7],
                    "tokens_used": r[8],
                    "cost_usd": r[9],
                    "started_wall_ts": r[10],
                    "updated_at": r[11],
                }
                for r in rows
            ]

    def active_count(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM runs WHERE outcome = 'running'").fetchone()
            return int(row[0]) if row else 0

    def append_log(self, run_id: str, event_type: str, content: str) -> None:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO run_logs (run_id, ts, event_type, content) VALUES (?, ?, ?, ?)",
                    (run_id, time.time(), event_type[:64], content[:8000]),
                )

    def get_logs(self, run_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, ts, event_type, content FROM run_logs WHERE run_id = ? ORDER BY id ASC LIMIT ?",
                (run_id, limit),
            ).fetchall()
            return [{"id": r[0], "ts": r[1], "type": r[2], "content": r[3]} for r in rows]
