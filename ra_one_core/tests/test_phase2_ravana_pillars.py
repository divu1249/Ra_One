import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTS_DIR = os.path.abspath(os.path.dirname(__file__))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

# Load pure-stdlib shims if optional pip packages are missing in container
import test_phase4_hydra_loop  # noqa: E402, F401

from audit_log import AuditLogger, GENESIS_HASH, default_tier_b_auditor  # noqa: E402
from checkpoint_store import CheckpointStore, canonical_outcome  # noqa: E402
from grounding import GroundingVerifier  # noqa: E402
from hydra_router import HydraCompletion, HydraRouter, OfflineTaskQueue  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from reasoning import (  # noqa: E402
    HypothesisLog,
    PlanOption,
    PlanStep,
    StepPlan,
    classify_task_complexity,
    select_best_option,
)
from runtime.engine import AutonomousRuntime, RuntimeConfig  # noqa: E402
from token_optimizer import ArtifactStore, ContextBudgetBuilder, ResponseToolCache  # noqa: E402


class Phase2RavanaPillarsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
        self.tmp = tempfile.TemporaryDirectory(prefix="raone_p2_")
        self.base = self.tmp.name

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)
        self.tmp.cleanup()

    def test_pillar1_reasoning_complexity_stepplan_premortem_and_hypothesis(self) -> None:
        self.assertEqual(classify_task_complexity("2 + 2"), "fast_path")
        self.assertEqual(classify_task_complexity("Audit security posture and design multi-step migration"), "deliberate_path")

        with self.assertRaises(ValueError):
            PlanStep(step_id="s1", description="do work", action="run_python", check="")

        plan = StepPlan(
            goal="Verify build",
            mode="deliberate_path",
            steps=[
                PlanStep(step_id="s1", description="Run unit tests", action="run_python", check="exit_code==0"),
                PlanStep(step_id="s2", description="Write report", action="fs_write_workdir", check="file_exists"),
            ],
            max_replans=1,
        )
        self.assertEqual(plan.current_step.step_id, "s1")  # type: ignore[union-attr]
        plan.mark_current_passed()
        self.assertEqual(plan.current_step.step_id, "s2")  # type: ignore[union-attr]
        plan.replan("scope shifted", [PlanStep(step_id="s3", description="Single check", action="run_python", check="ok")])
        self.assertEqual(plan.replan_count, 1)
        self.assertFalse(plan.can_replan())
        with self.assertRaises(RuntimeError):
            plan.replan("second replan", [PlanStep(step_id="s4", description="fail", action="run_python", check="ok")])

        opt_a = PlanOption("a", "Heavy rewrite", pre_mortem_failures=["Regression risk"], risk_score=0.8, cost_score=0.7)
        opt_b = PlanOption("b", "Surgical patch", pre_mortem_failures=["Edge case miss"], risk_score=0.2, cost_score=0.2)
        winner = select_best_option([opt_a, opt_b])
        self.assertEqual(winner.option_id, "b")
        self.assertTrue(opt_b.selected)
        self.assertFalse(opt_a.selected)

        with self.assertRaises(ValueError):
            select_best_option([PlanOption("bad", "No premortem", pre_mortem_failures=[])])

        hlog = HypothesisLog()
        hlog.propose(1, "Missing utf-8 encoding flag causes UnicodeDecodeError", "Opening with encoding='utf-8' passes")
        hlog.record_observation("UnicodeDecodeError persisted", confirmed=False, belief_updated="Input is latin-1")
        self.assertTrue(hlog.is_repeated_refuted_hypothesis("Missing utf-8 encoding flag causes UnicodeDecodeError"))

    def test_pillar2_audit_log_hash_chain_redaction_tamper_and_cli(self) -> None:
        log_path = os.path.join(self.base, "audit_log.jsonl")
        os.environ["OPENAI_API_KEY"] = "sk-live-secretvalue1234567890"
        auditor = AuditLogger(log_path)
        e1 = auditor.append(
            "llm_call",
            "actor",
            "groq",
            {"token": "sk-live-secretvalue1234567890", "tokens": 120, "provider": "groq", "cost_usd": 0.001},
            run_id="run_1",
        )
        e2 = auditor.append("tool_exec", "sandbox", "run_python", {"exit_code": 0}, outcome="ok", run_id="run_1")
        self.assertEqual(e1["prev_hash"], GENESIS_HASH)
        self.assertEqual(e2["prev_hash"], e1["entry_hash"])

        raw_log = open(log_path, "r", encoding="utf-8").read()
        self.assertNotIn("secretvalue1234567890", raw_log)

        ok_res = auditor.verify_chain()
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertEqual(ok_res["entries"], 2)

        cli_ok = subprocess.run(
            [sys.executable, os.path.join(CORE_DIR, "cli.py"), "audit", "verify", "--path", log_path, "--json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
        self.assertTrue(json.loads(cli_ok.stdout)["ok"])

        # Tamper line 1 details without updating hash
        lines = raw_log.splitlines(keepends=True)
        tampered_obj = json.loads(lines[0])
        tampered_obj["details"]["tokens"] = 999999
        lines[0] = json.dumps(tampered_obj) + "\n"
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.writelines(lines)

        bad_res = auditor.verify_chain()
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["tampered_seq"], 1)

        cli_bad = subprocess.run(
            [sys.executable, os.path.join(CORE_DIR, "cli.py"), "audit", "verify", "--path", log_path, "--json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(cli_bad.returncode, 1)
        self.assertFalse(json.loads(cli_bad.stdout)["ok"])

        # Tier-B default auditor also writes clean entry
        clean_log = AuditLogger(os.path.join(self.base, "tierb_audit.jsonl"))
        res_aud = default_tier_b_auditor(self.base, "schemas.py", "x = 1\n", audit_logger=clean_log)
        self.assertTrue(res_aud["approved"])
        self.assertTrue(clean_log.verify_chain()["ok"])

    def test_pillar4_canonical_outcomes_queue_backoff_and_oscillation_cycle_detection(self) -> None:
        self.assertEqual(canonical_outcome("done"), "DONE")
        self.assertEqual(canonical_outcome("blocked"), "BLOCKED")
        self.assertEqual(canonical_outcome("killed", "Token budget exceeded"), "BUDGET_EXHAUSTED")
        self.assertEqual(canonical_outcome("killed", "Supervisor kill switch"), "KILLED")

        q = OfflineTaskQueue(db_path=os.path.join(self.base, "queue.db"))
        tid = q.enqueue("test task", "offline")
        status1 = q.record_attempt(tid, "err1", max_attempts=2, backoff_seconds=60.0)
        self.assertEqual(status1, "queued")
        self.assertEqual(len(q.list_pending(ready_only=True)), 0)
        self.assertEqual(len(q.list_pending(ready_only=False)), 1)
        status2 = q.record_attempt(tid, "err2", max_attempts=2, backoff_seconds=0.0)
        self.assertEqual(status2, "dead_letter")
        self.assertEqual(len(q.list_dead_letter()), 1)
        self.assertTrue(q.requeue_dead_letter(tid))
        self.assertEqual(q.pending_count(), 1)

        # Verify A->B->A oscillation triggers escalation/blocked quickly in runtime
        class OscillatingRouter(HydraRouter):
            def __init__(self, queue_obj: OfflineTaskQueue) -> None:
                super().__init__(queue=queue_obj)
                self.calls = 0

            async def complete(self, messages, **kwargs):
                self.calls += 1
                role = kwargs.get("role", "actor")
                if role == "critic":
                    return HydraCompletion(
                        content=json.dumps(
                            {"approved": False, "faults": ["Verification rejected"], "corrective_directive": "Fix assertion"}
                        ),
                        provider="deepseek",
                        model="ds",
                        tier="TIER_0",
                        latency_ms=5.0,
                        tokens_estimated=15,
                    )
                # Alternate between code A and code B while failing identically -> A->B->A oscillation
                code = "assert 1 == 2\n" if self.calls % 2 == 1 else "assert 2 == 3\n"
                return HydraCompletion(
                    content=f'```json\n{{"thought":"try","plan":["step"],"action":"run_python","response":"x"}}\n```\n```python\n{code}```',
                    provider="groq",
                    model="llama",
                    tier="TIER_0",
                    latency_ms=5.0,
                    tokens_estimated=20,
                )

        ckpt = CheckpointStore(db_path=os.path.join(self.base, "ckpt.db"))
        mem = EpisodicMemoryStore(sqlite_path=os.path.join(self.base, "mem.db"))
        mut = MutationEngine(base_dir=self.base)
        rt = AutonomousRuntime(
            router=OscillatingRouter(queue_obj=q),
            memory=mem,
            mutation_engine=mut,
            checkpoint_store=ckpt,
            config=RuntimeConfig(workdir=self.base, db_path=ckpt.db_path, max_iterations=6),
        )
        events: list[tuple[str, str]] = []

        async def _emit(t: str, c: str) -> None:
            events.append((t, c))

        res = asyncio.run(rt.execute_run("oscillate until blocked", _emit))
        self.assertEqual(res["canonical_outcome"], "BLOCKED")
        self.assertTrue(any("ESCALATION 1" in c for _, c in events))

    def test_pillar6_artifact_store_budget_builder_cache_and_skill_costs(self) -> None:
        store = ArtifactStore(os.path.join(self.base, "artifacts"))
        large = "line\n" * 600
        meta = store.put(large, kind="log", label="huge_stdout")
        self.assertTrue(meta["artifact_id"].startswith("art_"))
        self.assertTrue(store.exists(meta["artifact_id"]))
        self.assertEqual(store.get(meta["artifact_id"]), large)
        ptr = store.pointer_summary(meta["artifact_id"])
        self.assertLess(len(ptr), len(large))

        builder = ContextBudgetBuilder(max_prompt_tokens=200)
        line_range = builder.extract_line_range("a\nb\nc\nd\n", 2, 3)
        self.assertIn("2: b", line_range)
        self.assertIn("3: c", line_range)
        diff = builder.extract_diff("x = 1\n", "x = 2\n", "demo.py")
        self.assertIn("-x = 1", diff)
        self.assertIn("+x = 2", diff)
        built = builder.build([("TASK", "short task", 0), ("HUGE", "Z" * 5000, 5)])
        self.assertIn("short task", built)
        self.assertLessEqual(len(built), 200 * 4 + 60)

        cache = ResponseToolCache(db_path=os.path.join(self.base, "cache.db"), default_ttl_seconds=60.0)
        k = cache.make_key("read", {"path": "foo.py"})
        cache.set(k, {"ok": True, "lines": 10}, namespace="read")
        self.assertEqual(cache.get(k), {"ok": True, "lines": 10})
        cache.invalidate("read")
        self.assertIsNone(cache.get(k))

        router = HydraRouter(queue=OfflineTaskQueue(db_path=os.path.join(self.base, "q2.db")))
        router.record_skill_usage(run_id="r1", skill="security_defensive", tokens=350, cost_usd=0.002)
        metrics = router.get_metrics_summary()
        self.assertEqual(metrics["skill_costs"]["by_skill"]["security_defensive"]["tokens"], 350)

    def test_pillar7_grounding_verifier_catches_fake_citations_and_ungrounded_claims(self) -> None:
        gv = GroundingVerifier()
        # Fabricated URL + missing file:line + ungrounded artifact ID -> must abstain
        fake = gv.verify_response(
            "Verified from https://fake.example.com/nope and missing.py:99 and art_deadbeef1234 showing 99.9% pass rate.",
            observed_urls=["https://real.example.org/docs"],
            observed_files=["real.py"],
            observed_artifacts=["art_000011112222"],
            workdir=self.base,
            strict=True,
        )
        self.assertFalse(fake.grounded)
        self.assertTrue(fake.abstain)
        self.assertTrue(len(fake.fabricated_citations) >= 3)

        # Real observed file + observed URL + observed tool output -> grounded
        real_file = os.path.join(self.base, "real.py")
        with open(real_file, "w", encoding="utf-8") as fh:
            fh.write("def ok():\n    return True\n")
        good = gv.verify_response(
            "Confirmed at real.py:2 and https://real.example.org/docs with art_000011112222.",
            observed_urls=["https://real.example.org/docs"],
            observed_files=["real.py"],
            observed_artifacts=["art_000011112222"],
            observed_tool_outputs=["test pass 100%"],
            workdir=self.base,
            explicit_citations=[{"kind": "file_line", "ref": "real.py:2"}],
            strict=True,
        )
        self.assertTrue(good.grounded, good.reason)
        self.assertFalse(good.abstain)


if __name__ == "__main__":
    unittest.main()
