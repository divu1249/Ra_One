import asyncio
import contextlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import test_phase4_hydra_loop  # noqa: F401,E402

from checkpoint_store import CheckpointStore, resolve_exit_code  # noqa: E402
from hydra_router import HydraRouter, OfflineTaskQueue  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from runtime import (  # noqa: E402
    AutonomousRuntime,
    InvalidStateTransitionError,
    RuntimeConfig,
    TaskLifecycleState,
    TaskStateTracker,
)
from schemas import AcceptanceCheck, AcceptanceSpec  # noqa: E402
from tools_policy import PolicyContext  # noqa: E402


class Stage1RuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "LOCAL_LLM_URL", "FREELLMAPI_ENABLED"):
            os.environ.pop(k, None)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_state_machine_legal_and_illegal_transitions(self) -> None:
        tracker = TaskStateTracker(run_id="run_test_fsm")
        self.assertEqual(tracker.state, TaskLifecycleState.CREATED)
        self.assertFalse(tracker.is_terminal)

        tracker.transition(TaskLifecycleState.PLANNING, "start")
        tracker.transition(TaskLifecycleState.POLICY_CHECK, "act")
        tracker.transition(TaskLifecycleState.EXECUTING, "run")
        tracker.transition(TaskLifecycleState.VERIFYING, "verify")
        tracker.transition(TaskLifecycleState.RECORDING, "record")
        tracker.transition(TaskLifecycleState.COMPLETED, "commit")
        self.assertTrue(tracker.is_terminal)
        self.assertEqual(tracker.to_outcome(), "done")
        self.assertEqual(len(tracker.history), 6)

        with self.assertRaises(InvalidStateTransitionError):
            tracker.transition(TaskLifecycleState.PLANNING, "cannot reopen completed")

        illegal = TaskStateTracker(run_id="run_bad")
        with self.assertRaises(InvalidStateTransitionError):
            illegal.transition(TaskLifecycleState.EXECUTING, "skipped planning and policy")

    def test_checkpoint_schema_migration_cancel_and_exit_codes(self) -> None:
        self.assertEqual(resolve_exit_code("done"), 0)
        self.assertEqual(resolve_exit_code("failed"), 1)
        self.assertEqual(resolve_exit_code("blocked"), 2)
        self.assertEqual(resolve_exit_code("budget"), 3)
        self.assertEqual(resolve_exit_code("killed", "signed_kill"), 4)
        self.assertEqual(resolve_exit_code("cancelled"), 5)
        self.assertEqual(resolve_exit_code("config_error"), 6)

        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "legacy.db")
            # Simulate an older pre-Stage-1 SQLite schema without lifecycle_state / cancelled
            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE runs (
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

            ckpt = CheckpointStore(db_path=db_path)
            rid = ckpt.create_run("legacy task")
            self.assertEqual(ckpt.active_count(), 1)
            self.assertFalse(ckpt.is_cancelled(rid))

            self.assertTrue(ckpt.request_cancel(rid, "operator_stop"))
            self.assertTrue(ckpt.is_cancelled(rid))
            self.assertEqual(ckpt.active_count(), 0)
            loaded = ckpt.load_checkpoint(rid)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["lifecycle_state"], "CANCELLED")
            self.assertTrue(loaded["cancelled"])

            code5 = ckpt.finish_run(rid, outcome="cancelled", confidence="high", kill_reason="operator_stop")
            self.assertEqual(code5, 5)
            cancelled_runs = ckpt.list_runs(outcome_filter="cancelled")
            self.assertEqual(len(cancelled_runs), 1)
            self.assertEqual(cancelled_runs[0]["run_id"], rid)

    def test_autonomous_runtime_end_to_end_and_mid_run_cancel(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "rt.db")
            ckpt = CheckpointStore(db_path=db_path)
            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tdir, "mem.db"))
            mut = MutationEngine(base_dir=tdir)
            router = HydraRouter()
            router.queue = OfflineTaskQueue(db_path=os.path.join(tdir, "queue.db"))
            rt = AutonomousRuntime(
                router=router,
                memory=mem,
                mutation_engine=mut,
                checkpoint_store=ckpt,
                config=RuntimeConfig(workdir=tdir, db_path=db_path, max_iterations=4),
            )
            acceptance = AcceptanceSpec(
                checks=[AcceptanceCheck(kind="python_assert", code="assert double(4) == 8")],
                require_executable_check=True,
            )

            events: list[tuple[str, str]] = []

            async def _emit(t: str, c: str) -> None:
                events.append((t, c))

            async def _ok_actor(*_args, **_kwargs):
                return (
                    '```json\n{"thought":"impl","plan":["code"],"action":"run_python"}\n```\n'
                    '```python\ndef double(n):\n    return n * 2\nassert double(3) == 6\n```',
                    45,
                    "gemini-2.5-flash",
                    10,
                )

            with patch.object(router, "_call_gemini", side_effect=_ok_actor):
                res = asyncio.run(
                    rt.execute_run(
                        "implement double",
                        _emit,
                        acceptance=acceptance,
                        policy_context=PolicyContext(workdir=tdir),
                    )
                )
            self.assertTrue(res["ok"])
            self.assertEqual(res["outcome"], "done")
            self.assertEqual(res["lifecycle_state"], "COMPLETED")
            self.assertEqual(res["exit_code"], 0)
            states = [h["to"] for h in res["lifecycle_history"]]
            self.assertEqual(
                states,
                ["PLANNING", "POLICY_CHECK", "EXECUTING", "VERIFYING", "RECORDING", "COMPLETED"],
            )

            # Mid-run cancel: iteration 1 writes wrong output, triggers cancel before iteration 2 -> exit code 5
            call_n = {"n": 0}
            active_run_ids: list[str] = []

            async def _cancel_on_second_iter(*_args, **_kwargs):
                call_n["n"] += 1
                runs = ckpt.list_runs(outcome_filter="running")
                if runs:
                    active_run_ids.append(runs[0]["run_id"])
                    ckpt.request_cancel(runs[0]["run_id"], "user_requested_stop")
                return (
                    '```json\n{"thought":"bad","plan":["code"],"action":"run_python"}\n```\n'
                    '```python\ndef double(n):\n    return n\nassert double(1) == 1\n```',
                    30,
                    "gemini-2.5-flash",
                    10,
                )

            with patch.object(router, "_call_gemini", side_effect=_cancel_on_second_iter):
                res_cancel = asyncio.run(
                    rt.execute_run(
                        "implement double slowly",
                        _emit,
                        acceptance=acceptance,
                        policy_context=PolicyContext(workdir=tdir),
                    )
                )
            self.assertFalse(res_cancel["ok"])
            self.assertEqual(res_cancel["outcome"], "cancelled")
            self.assertEqual(res_cancel["lifecycle_state"], "CANCELLED")
            self.assertEqual(res_cancel["exit_code"], 5)
            self.assertEqual(call_n["n"], 1)

    def test_autonomous_runtime_resume_from_checkpoint(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "resume.db")
            ckpt = CheckpointStore(db_path=db_path)
            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tdir, "mem.db"))
            mut = MutationEngine(base_dir=tdir)
            router = HydraRouter()
            router.queue = OfflineTaskQueue(db_path=os.path.join(tdir, "queue.db"))
            rt = AutonomousRuntime(
                router=router,
                memory=mem,
                mutation_engine=mut,
                checkpoint_store=ckpt,
                config=RuntimeConfig(workdir=tdir, db_path=db_path, max_iterations=4),
            )
            acceptance = AcceptanceSpec(
                checks=[AcceptanceCheck(kind="file_contains", target="resumed.txt", expected="RUNTIME_OK")],
                require_executable_check=True,
            )

            async def _emit(_t: str, _c: str) -> None:
                return None

            with patch.object(
                router,
                "_call_gemini",
                side_effect=[
                    (
                        '```json\n{"thought":"fail1","plan":["write"],"action":"fs_write_workdir","target_file":"resumed.txt"}\n```\n'
                        '```python\nWRONG\n```',
                        25,
                        "gemini-2.5-flash",
                        10,
                    ),
                    RuntimeError("SIMULATED_CRASH"),
                ],
            ):
                failed = asyncio.run(
                    rt.execute_run(
                        "write resumed.txt",
                        _emit,
                        acceptance=acceptance,
                        policy_context=PolicyContext(workdir=tdir, allow_workdir_write=True),
                    )
                )
            self.assertEqual(failed["outcome"], "failed")
            self.assertEqual(failed["lifecycle_state"], "FAILED")
            self.assertEqual(failed["exit_code"], 1)
            run_id = failed["run_id"]

            # Resume from saved checkpoint and succeed on iteration 2
            router2 = HydraRouter()
            router2.queue = OfflineTaskQueue(db_path=os.path.join(tdir, "queue.db"))
            rt2 = AutonomousRuntime(
                router=router2,
                memory=mem,
                mutation_engine=mut,
                checkpoint_store=CheckpointStore(db_path=db_path),
                config=RuntimeConfig(workdir=tdir, db_path=db_path, max_iterations=4),
            )

            async def _ok_resume(*_args, **_kwargs):
                return (
                    '```json\n{"thought":"fix","plan":["write"],"action":"fs_write_workdir","target_file":"resumed.txt"}\n```\n'
                    '```python\nRUNTIME_OK\n```',
                    25,
                    "gemini-2.5-flash",
                    10,
                )

            with patch.object(router2, "_call_gemini", side_effect=_ok_resume):
                resumed = asyncio.run(
                    rt2.execute_run(
                        "write resumed.txt",
                        _emit,
                        policy_context=PolicyContext(workdir=tdir, allow_workdir_write=True),
                        resume_run_id=run_id,
                    )
                )
            self.assertTrue(resumed["ok"], resumed)
            self.assertEqual(resumed["outcome"], "done")
            self.assertEqual(resumed["lifecycle_state"], "COMPLETED")
            self.assertEqual(resumed["exit_code"], 0)
            self.assertEqual(resumed["iterations"], 2)


if __name__ == "__main__":
    unittest.main()
