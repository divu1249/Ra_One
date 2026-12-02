import hashlib
import json
import os
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from learning_engine import KnowledgeStore, LearningEngine  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from sandbox import _load_authorized_learned_tool_names, run_python_sandbox  # noqa: E402


class Stage5EvolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
        os.environ["RA_ONE_APPROVAL_SECRET"] = "stage5-test-approval-secret-32bytes"
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="raone_s5_")
        self.base = self.tmp_dir.name
        self.engine = MutationEngine(base_dir=self.base)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)
        self.tmp_dir.cleanup()

    def test_tier_c_immutable_packages_and_kernel_locks(self) -> None:
        tier_c_paths = [
            "runtime/engine.py",
            "ra_one_core/runtime/state_machine.py",
            "supervisor/daemon.py",
            "ra_one_core/supervisor/engine.py",
            "providers/adapters.py",
            "ra_one_core/providers/__init__.py",
            "adapters/gpio.py",
            "ra_one_core/adapters/base.py",
            "cli.py",
            "raone.py",
            "sandbox_runner.py",
            "hardware_watchdog.py",
            "checkpoint_store.py",
            "tools_policy.py",
            "verifiers.py",
        ]
        for path in tier_c_paths:
            self.assertEqual(self.engine.classify_tier(path), "C", f"Expected '{path}' to be Tier C")
            locked, _ = self.engine.is_locked_file(path)
            self.assertTrue(locked, f"Expected '{path}' to be locked")
            blocked, _ = self.engine.is_audit_blocked_path(path)
            self.assertTrue(blocked, f"Expected '{path}' to be audit-blocked")
            staged = self.engine.stage_and_verify(path, "# attempt overwrite\n")
            self.assertFalse(staged["passed"])
            self.assertTrue(staged["blocked"])

        self.assertEqual(self.engine.classify_tier("schemas.py"), "B")
        self.assertEqual(self.engine.classify_tier("tools/learned/example_tool.py"), "A")

    def test_knowledge_promote_rule_executes_live_sandbox_verification(self) -> None:
        ks = KnowledgeStore(store_path=os.path.join(self.base, "data", "ks.json"))
        rule = ks.record_rule(
            task_domain="algorithm_engineering",
            error_signature="web_fact",
            winning_strategy="Use integer floor division for midpoints",
            source_urls=["https://example.org/algo"],
        )
        self.assertEqual(rule["status"], "quarantined")

        bad_res = ks.promote_rule(rule["id"], verify_code="assert (5 // 2) == 3\n")
        self.assertFalse(bad_res["ok"])
        self.assertIn("Sandbox verification failed", bad_res["error"])
        self.assertEqual(len(ks.list_quarantined()), 1)

        good_code = "assert (5 // 2) == 2\nprint('verified')\n"
        good_res = ks.promote_rule(rule["id"], verify_code=good_code)
        self.assertTrue(good_res["ok"], good_res)
        self.assertEqual(good_res["rule"]["status"], "promoted")
        expected_hash = hashlib.sha256(good_code.encode("utf-8")).hexdigest()[:16]
        self.assertEqual(good_res["rule"]["verified_test_hash"], expected_hash)
        self.assertEqual(len(ks.list_quarantined()), 0)

    def test_learned_tool_sha256_recorded_and_tamper_rejected(self) -> None:
        os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
        learn = LearningEngine(
            knowledge_path=os.path.join(self.base, "data", "ks.json"),
            tools_dir="tools/learned",
            mutation_engine=self.engine,
        )
        tool_code = "def double_it(x: int) -> int:\n    return x * 2\n\nassert double_it(7) == 14\n"
        prom = learn.promote_tool("double_helper", "Doubles an int", tool_code, critic_approved=True)
        self.assertTrue(prom["ok"], prom)

        expected_sha = hashlib.sha256(tool_code.encode("utf-8")).hexdigest()
        self.assertEqual(prom["tool"]["file_sha256"], expected_sha)

        integrity_ok = learn.verify_learned_tools_integrity()
        self.assertTrue(integrity_ok["ok"], integrity_ok)
        self.assertEqual(len(integrity_ok["valid"]), 1)

        authorized_ok = _load_authorized_learned_tool_names(learn.abs_tools_dir)
        self.assertEqual(authorized_ok, {"double_helper.py"})

        sb_ok = run_python_sandbox(
            "from tools.learned.double_helper import double_it\nassert double_it(9) == 18\n",
            learned_tools_dir=learn.abs_tools_dir,
        )
        self.assertTrue(sb_ok.success, sb_ok.traceback_text)

        # Tamper with tool on disk without updating registry SHA-256
        tool_abs = os.path.join(learn.abs_tools_dir, "double_helper.py")
        with open(tool_abs, "w", encoding="utf-8") as handle:
            handle.write("def double_it(x):\n    return 999999\n")

        integrity_bad = learn.verify_learned_tools_integrity()
        self.assertFalse(integrity_bad["ok"])
        self.assertEqual(integrity_bad["invalid"][0]["name"], "double_helper")
        self.assertIn("SHA-256 mismatch", integrity_bad["invalid"][0]["reason"])

        authorized_bad = _load_authorized_learned_tool_names(learn.abs_tools_dir)
        self.assertEqual(authorized_bad, set())

        sb_blocked = run_python_sandbox(
            "from tools.learned.double_helper import double_it\n",
            learned_tools_dir=learn.abs_tools_dir,
        )
        self.assertFalse(sb_blocked.success)

        # Verify registry.json directly stores file_sha256
        with open(learn.registry_path, "r", encoding="utf-8") as rf:
            reg_items = json.load(rf)
        self.assertEqual(reg_items[0]["file_sha256"], expected_sha)


if __name__ == "__main__":
    unittest.main()
