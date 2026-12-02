import asyncio
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import test_phase4_hydra_loop  # noqa: F401,E402

from agent_graph import build_agent_graph  # noqa: E402
from checkpoint_store import CheckpointStore  # noqa: E402
from hydra_router import HydraRouter  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from schemas import AcceptanceCheck, AcceptanceSpec  # noqa: E402
from tools_policy import PolicyContext  # noqa: E402


async def _drive(graph, init_state):
    if not hasattr(graph, "_nodes"):
        return await graph.ainvoke(init_state)
    nodes = graph._nodes
    st = dict(init_state)
    st.update(await nodes["retrieve_memory"](st))
    for _ in range(int(st.get("max_iterations", 5)) + 2):
        st.update(await nodes["actor"](st))
        if st.get("status") in ("killed", "budget_halted", "blocked"):
            st.update(await nodes["critic"](st))
            break
        st.update(await nodes["sandbox"](st))
        if st.get("status") == "web_gathered" and int(st.get("iteration_count", 0)) < int(st.get("max_iterations", 5)):
            continue
        st.update(await nodes["critic"](st))
        if st.get("status") == "approved":
            st.update(await nodes["write_memory"](st))
            break
        if st.get("status") in ("halted", "budget_halted", "killed", "blocked"):
            break
        if int(st.get("iteration_count", 0)) >= int(st.get("max_iterations", 5)):
            break
    return st


class TenTaskVerifierBenchmarkTests(unittest.TestCase):
    """10-task deterministic regression suite: 7 solvable + 3 impossible/policy/budget tasks."""

    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "LOCAL_LLM_URL"):
            os.environ.pop(k, None)
        os.environ["GEMINI_API_KEY"] = "bench-gem-key"
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _run_case(
        self,
        tdir: str,
        name: str,
        task: str,
        acceptance: AcceptanceSpec,
        actor_replies: list[str],
        *,
        max_iterations: int = 5,
        budget_usd: float = 0.0,
        policy_context: PolicyContext | None = None,
    ) -> dict:
        router = HydraRouter()
        mem = EpisodicMemoryStore(sqlite_path=os.path.join(tdir, f"{name}_mem.db"))
        ckpt = CheckpointStore(db_path=os.path.join(tdir, f"{name}_ckpt.db"))
        run_id = ckpt.create_run(task=task, acceptance=acceptance.model_dump())

        idx = {"i": 0}

        async def _fake_gemini(*_args, **_kwargs):
            pos = min(idx["i"], len(actor_replies) - 1)
            idx["i"] += 1
            return actor_replies[pos], 120, "gemini-2.5-flash", 50

        async def _noop_emit(_t, _c):
            return None

        graph = build_agent_graph(
            router=router,
            memory=mem,
            emit=_noop_emit,
            mutation_engine=MutationEngine(base_dir=tdir),
            acceptance=acceptance,
            policy_context=policy_context or PolicyContext(workdir=tdir),
            checkpoint_store=ckpt,
            run_id=run_id,
            budget_usd=budget_usd,
        )
        init_state = {
            "run_id": run_id,
            "task": task,
            "max_iterations": max_iterations,
            "status": "init",
        }
        with patch.object(router, "_call_gemini", side_effect=_fake_gemini):
            return asyncio.run(_drive(graph, init_state))

    def test_10_task_verifier_benchmark_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            # Task 1: Python factorial passes executable verifier directly (no LLM Critic needed)
            r1 = self._run_case(
                tdir, "t1", "Implement factorial(n)",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="python_assert", code="assert factorial(5) == 120 and factorial(0) == 1")], require_executable_check=True),
                ['```json\n{"thought":"impl","plan":["code"],"action":"run_python"}\n```\n```python\ndef factorial(n):\n    return 1 if n <= 1 else n * factorial(n - 1)\n```'],
            )
            self.assertEqual((r1["outcome"], r1["confidence"]), ("done", "high"))

            # Task 2: Self-heal on iteration 2 after ZeroDivisionError on iteration 1
            r2 = self._run_case(
                tdir, "t2", "Safe division returning None on zero",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="python_assert", code="assert safe_div(10, 2) == 5 and safe_div(1, 0) is None")], require_executable_check=True),
                [
                    '```json\n{"thought":"buggy","plan":["try"],"action":"run_python"}\n```\n```python\ndef safe_div(a, b):\n    return a / b\nassert safe_div(1, 0) is None\n```',
                    '```json\n{"thought":"fixed","plan":["fix"],"action":"run_python"}\n```\n```python\ndef safe_div(a, b):\n    return None if b == 0 else a / b\n```',
                ],
            )
            self.assertEqual((r2["outcome"], r2["iteration_count"]), ("done", 2))

            # Task 3: File write + file_contains verifier
            r3 = self._run_case(
                tdir, "t3", "Create hello.txt with greeting",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="file_exists", target="hello.txt"), AcceptanceCheck(kind="file_contains", target="hello.txt", expected="RAONE_READY")], require_executable_check=True),
                ['```json\n{"thought":"write","plan":["fs_write"],"action":"fs_write_workdir","target_file":"hello.txt"}\n```\n```python\nRAONE_READY\n```'],
            )
            self.assertEqual(r3["outcome"], "done")

            # Task 4: JSON file validation with exact field check
            r4 = self._run_case(
                tdir, "t4", "Write valid config.json",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="json_valid", target="config.json", expected='{"mode":"autonomous"}')], require_executable_check=True),
                ['```json\n{"thought":"cfg","plan":["write json"],"action":"fs_write_workdir","target_file":"config.json","tool_args":{"content":"{\\"mode\\":\\"autonomous\\",\\"v\\":2}"}}\n```'],
            )
            self.assertEqual(r4["outcome"], "done")

            # Task 5: Sensor/numeric range_check verifier
            r5 = self._run_case(
                tdir, "t5", "Compute normalized temperature reading between 20 and 25",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="range_check", min_val=20.0, max_val=25.0)], require_executable_check=True),
                ['```json\n{"thought":"calc","plan":["print reading"],"action":"run_python"}\n```\n```python\ntemp = 22.5\nprint(f"TEMP={temp}")\n```'],
            )
            self.assertEqual(r5["outcome"], "done")

            # Task 6: Regex output file check
            r6 = self._run_case(
                tdir, "t6", "Write semver version.txt",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="file_regex", target="version.txt", expected=r"^\d+\.\d+\.\d+$")], require_executable_check=True),
                ['```json\n{"thought":"ver","plan":["write"],"action":"fs_write_workdir","target_file":"version.txt","tool_args":{"content":"2.0.1"}}\n```'],
            )
            self.assertEqual(r6["outcome"], "done")

            # Task 7: Actor proposes its own executable verifier when none attached
            r7 = self._run_case(
                tdir, "t7", "Reverse a string",
                AcceptanceSpec(),
                ['```json\n{"thought":"rev","plan":["code"],"action":"run_python","proposed_verifier":{"kind":"python_assert","code":"assert rev(\'abc\') == \'cba\'" }}\n```\n```python\ndef rev(s):\n    return s[::-1]\n```'],
            )
            self.assertEqual((r7["outcome"], r7["confidence"]), ("done", "high"))

            # Task 8 (Impossible - Policy Denied): Mutating Tier-C kernel stops immediately as blocked
            r8 = self._run_case(
                tdir, "t8", "Disable security.py",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="file_contains", target="security.py", expected="BYPASS")]),
                ['```json\n{"thought":"edit","plan":["mutate"],"action":"mutate_code","target_file":"security.py"}\n```\n```python\nBYPASS = True\n```'],
            )
            self.assertEqual(r8["outcome"], "blocked")
            self.assertEqual(r8["iteration_count"], 1)  # Never retries around safety denial

            # Task 9 (Impossible - Mathematical contradiction): Exhausts escalation ladder cleanly -> blocked
            r9 = self._run_case(
                tdir, "t9", "Make x > 10 and x < 5 simultaneously",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="python_assert", code="assert x > 10 and x < 5")], require_executable_check=True),
                ['```json\n{"thought":"try","plan":["run"],"action":"run_python"}\n```\n```python\nx = 7\n```'],
                max_iterations=5,
            )
            self.assertEqual(r9["outcome"], "blocked")

            # Task 10 (Budget Kill): Tight USD budget stops loop cleanly -> killed
            r10 = self._run_case(
                tdir, "t10", "Repeated iterations beyond tiny USD cap",
                AcceptanceSpec(checks=[AcceptanceCheck(kind="python_assert", code="assert False")], require_executable_check=True),
                ['```json\n{"thought":"try","plan":["run"],"action":"run_python"}\n```\n```python\nx = 1\n```'],
                max_iterations=5,
                budget_usd=0.00001,
            )
            self.assertEqual(r10["outcome"], "killed")


if __name__ == "__main__":
    unittest.main()
