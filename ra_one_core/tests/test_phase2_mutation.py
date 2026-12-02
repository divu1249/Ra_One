import asyncio
import json
import os
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from learning_engine import KnowledgeStore, LearningEngine  # noqa: E402
from mutation_engine import LedgerCorruptError, MutationEngine  # noqa: E402


class Phase2MutationSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="raone_p2_")
        self.base = self.tmp_dir.name
        self.engine = MutationEngine(base_dir=self.base, approval_secret=b"test-hmac-secret-32bytes-minimum")

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)
        self.tmp_dir.cleanup()

    def test_kernel_locks_block_bypasses_and_outside_allowlist(self) -> None:
        blocked_paths = [
            ".env",
            "./.env",
            "././.env.local",
            "x/../main.py",
            "x/../hydra_router.py",
            "x/../agent_graph.py",
            "security.py",
            "learning_engine.py",
            "web_engine.py",
            "memory_store.py",
            "schemas.py",
            "Dockerfile",
            "requirements.txt",
            "docker-compose.yml",
            "server.ts",
            "package.json",
            "tools/learned/registry.json",
            "/etc/passwd",
            "tools/unrelated/hack.py",
            "server/agent.ts",
        ]
        for path in blocked_paths:
            locked, reason = self.engine.is_locked_file(path)
            self.assertTrue(locked, f"Expected '{path}' to be locked, but it was allowed!")
            self.assertTrue(reason)

        allowed_paths = [
            "tools/learned/math_helper.py",
            "strategies/planner.py",
            "ra_one_core/tools/learned/calc_tool.py",
            "ra_one_core/strategies/fast_path.py",
            "ra_one_core/sandbox_probe.py",
            "sandbox_probe.py",
        ]
        for path in allowed_paths:
            locked, reason = self.engine.is_locked_file(path)
            self.assertFalse(locked, f"Expected '{path}' to be allowed, got lock reason: {reason}")

    def test_symlink_escape_is_blocked(self) -> None:
        os.makedirs(os.path.join(self.base, "tools"), exist_ok=True)
        outside_dir = tempfile.mkdtemp(prefix="raone_outside_")
        try:
            os.symlink(outside_dir, os.path.join(self.base, "tools", "learned"))
            locked, _ = self.engine.is_locked_file("tools/learned/escape.py")
            self.assertTrue(locked)
        finally:
            os.rmdir(outside_dir)

        # Also block symlink pointing to a locked kernel file inside workspace
        kernel_file = os.path.join(self.base, "main.py")
        with open(kernel_file, "w", encoding="utf-8") as f:
            f.write("# kernel\n")
        os.makedirs(os.path.join(self.base, "strategies"), exist_ok=True)
        os.symlink(kernel_file, os.path.join(self.base, "strategies", "sneaky.py"))
        locked_inner, _ = self.engine.is_locked_file("strategies/sneaky.py")
        self.assertTrue(locked_inner)

    def test_apply_requires_hmac_critic_approval_and_hash_integrity(self) -> None:
        code = "def add_nums(a, b):\n    return a + b\n\nassert add_nums(2, 3) == 5\n"
        staged = self.engine.stage_and_verify("tools/learned/add_tool.py", code)
        self.assertTrue(staged["passed"], staged.get("report"))
        mut_id = staged["mutation_id"]

        # Without critic_approved=True
        res1 = self.engine.apply_mutation(mut_id, critic_approved=False)
        self.assertFalse(res1["ok"])

        # Even with critic_approved=True, missing cryptographic record_critic_approval must fail
        res2 = self.engine.apply_mutation(mut_id, critic_approved=True)
        self.assertFalse(res2["ok"])

        # Bind cryptographic approval
        bound = self.engine.record_critic_approval(mut_id, expected_code_sha256=staged["code_sha256"])
        self.assertTrue(bound["ok"])

        # Wrong expected hash fails
        bad_hash = self.engine.apply_mutation(mut_id, critic_approved=True, expected_code_sha256="0" * 64)
        self.assertFalse(bad_hash["ok"])

        # Valid apply succeeds and writes file
        ok_res = self.engine.apply_mutation(
            mut_id,
            critic_approved=True,
            expected_code_sha256=staged["code_sha256"],
        )
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertTrue(os.path.exists(os.path.join(self.base, "tools", "learned", "add_tool.py")))

        # Second apply from non-staged state fails
        reapply = self.engine.apply_mutation(mut_id, critic_approved=True)
        self.assertFalse(reapply["ok"])

    def test_rollback_restores_disk_and_reloads_python_module(self) -> None:
        pkg_root = os.path.join(self.base, "strategies")
        os.makedirs(pkg_root, exist_ok=True)
        target_abs = os.path.join(pkg_root, "dyn_mod_test.py")
        with open(target_abs, "w", encoding="utf-8") as f:
            f.write("VALUE = 1\n")

        sys.path.insert(0, self.base)
        try:
            import importlib

            mod = importlib.import_module("strategies.dyn_mod_test")
            self.assertEqual(mod.VALUE, 1)

            v2_code = "VALUE = 42\nassert VALUE == 42\n"
            staged = asyncio.run(self.engine.stage_and_verify_async("strategies/dyn_mod_test.py", v2_code))
            self.assertTrue(staged["passed"], staged.get("report"))
            mut_id = staged["mutation_id"]
            self.engine.record_critic_approval(mut_id, expected_code_sha256=staged["code_sha256"])
            applied = self.engine.apply_mutation(mut_id, critic_approved=True, expected_code_sha256=staged["code_sha256"])
            self.assertTrue(applied["ok"], applied)
            self.assertEqual(sys.modules["strategies.dyn_mod_test"].VALUE, 42)

            rolled = self.engine.rollback_mutation(mut_id)
            self.assertTrue(rolled["ok"], rolled)
            with open(target_abs, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "VALUE = 1\n")
            self.assertEqual(sys.modules["strategies.dyn_mod_test"].VALUE, 1)
        finally:
            sys.modules.pop("strategies.dyn_mod_test", None)
            sys.path.remove(self.base)

    def test_corrupt_ledger_quarantined_and_promote_tool_respects_live_mutation_gate(self) -> None:
        os.makedirs(self.engine.snapshots_dir, exist_ok=True)
        with open(self.engine.ledger_path, "w", encoding="utf-8") as f:
            f.write("{corrupt-json!!")

        with self.assertRaises(LedgerCorruptError):
            self.engine._load_ledger()

        quarantined = [p for p in os.listdir(self.engine.snapshots_dir) if ".corrupt." in p]
        self.assertEqual(len(quarantined), 1)

        learn = LearningEngine(
            knowledge_path=os.path.join(self.base, "data", "ks.json"),
            tools_dir="tools/learned",
            mutation_engine=self.engine,
        )
        tool_code = "def square(x: int) -> int:\n    return x * x\n\nassert square(4) == 16\n"

        # Without critic approval -> blocked
        denied = learn.promote_tool("square_tool", "squares ints", tool_code, critic_approved=False)
        self.assertFalse(denied["ok"])

        # With ALLOW_LIVE_MUTATIONS=false -> staged only, not written to disk or registry
        os.environ["ALLOW_LIVE_MUTATIONS"] = "false"
        staged_only = learn.promote_tool("square_tool", "squares ints", tool_code, critic_approved=True)
        self.assertTrue(staged_only["ok"])
        self.assertTrue(staged_only["staged_only"])
        self.assertEqual(learn.list_learned_tools(), [])
        self.assertFalse(os.path.exists(os.path.join(self.base, "tools", "learned", "square_tool.py")))

        # With ALLOW_LIVE_MUTATIONS=true -> applied, __init__.py created, registered
        os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
        promoted = learn.promote_tool("square_tool", "squares ints", tool_code, critic_approved=True)
        self.assertTrue(promoted["ok"], promoted)
        self.assertFalse(promoted["staged_only"])
        self.assertTrue(os.path.exists(os.path.join(self.base, "tools", "learned", "__init__.py")))
        self.assertTrue(os.path.exists(os.path.join(self.base, "tools", "learned", "square_tool.py")))
        self.assertEqual([t["name"] for t in learn.list_learned_tools()], ["square_tool"])

    def test_knowledge_store_monotonic_rule_ids_and_corrupt_quarantine(self) -> None:
        ks_path = os.path.join(self.base, "data", "knowledge.json")
        ks = KnowledgeStore(store_path=ks_path)
        ids = []
        for i in range(205):
            r = ks.record_rule("alg", f"sig_{i}", f"strat_{i}")
            ids.append(r["id"])
        self.assertEqual(ids, list(range(1, 206)))
        self.assertEqual(len(set(ids)), 205)

        # Reload from disk preserves next_rule_id > 205
        ks2 = KnowledgeStore(store_path=ks_path)
        r206 = ks2.record_rule("alg", "sig_206", "strat_206")
        self.assertEqual(r206["id"], 206)

        # Corrupt store quarantined cleanly
        with open(ks_path, "w", encoding="utf-8") as f:
            f.write("[not an object]")
        ks3 = KnowledgeStore(store_path=ks_path)
        listed = ks3.list_all()
        self.assertIsNotNone(listed["load_warning"])
        self.assertEqual(listed["rules_count"], 0)

    def test_approval_secret_independent_of_api_token_and_binds_target_and_base_hash(self) -> None:
        orig_api = os.environ.get("RA_ONE_API_TOKEN")
        orig_app = os.environ.get("RA_ONE_APPROVAL_SECRET")
        try:
            os.environ["RA_ONE_API_TOKEN"] = "known-api-token"
            os.environ["RA_ONE_APPROVAL_SECRET"] = "separate-approval-secret"
            eng = MutationEngine(base_dir=self.base)
            # Even knowing RA_ONE_API_TOKEN must not allow deriving _approval_secret
            code = "def f():\n    return 1\nassert f() == 1\n"
            staged = eng.stage_and_verify("tools/learned/bound_tool.py", code)
            self.assertTrue(staged["passed"])
            mut_id = staged["mutation_id"]
            self.assertTrue(eng.record_critic_approval(mut_id, expected_code_sha256=staged["code_sha256"])["ok"])

            # Tampering target_file or base_sha256 in ledger invalidates HMAC approval
            ledger = eng._load_ledger()
            ledger[-1]["target_file"] = "strategies/swapped.py"
            eng._save_ledger(ledger)
            tampered_target = eng.apply_mutation(mut_id, critic_approved=True, expected_code_sha256=staged["code_sha256"])
            self.assertFalse(tampered_target["ok"])

            ledger = eng._load_ledger()
            ledger[-1]["target_file"] = "tools/learned/bound_tool.py"
            ledger[-1]["base_sha256"] = "tampered"
            eng._save_ledger(ledger)
            tampered_base = eng.apply_mutation(mut_id, critic_approved=True, expected_code_sha256=staged["code_sha256"])
            self.assertFalse(tampered_base["ok"])
        finally:
            if orig_api is None:
                os.environ.pop("RA_ONE_API_TOKEN", None)
            else:
                os.environ["RA_ONE_API_TOKEN"] = orig_api
            if orig_app is None:
                os.environ.pop("RA_ONE_APPROVAL_SECRET", None)
            else:
                os.environ["RA_ONE_APPROVAL_SECRET"] = orig_app

    def test_audit_blocked_path_denylist(self) -> None:
        blocked = [
            ".env",
            ".raone_snapshots/mutations_ledger.json",
            "data/ra_one_episodic_memory.db",
            "data/knowledge_store.json",
            "main.py",
            "security.py",
            "tools/learned/registry.json",
            "../outside.py",
        ]
        for path in blocked:
            is_blocked, _ = self.engine.is_audit_blocked_path(path)
            self.assertTrue(is_blocked, f"Expected audit_code denylist to block '{path}'")

        for ok_path in ("tools/learned/helper.py", "strategies/planner.py", "ra_one_terminal/src/App.tsx"):
            is_blocked, reason = self.engine.is_audit_blocked_path(ok_path)
            self.assertFalse(is_blocked, f"Expected '{ok_path}' to be auditable, got: {reason}")


if __name__ == "__main__":
    unittest.main()
