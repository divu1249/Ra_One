import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import test_phase4_hydra_loop  # noqa: F401,E402

import cli as raone_cli  # noqa: E402
from checkpoint_store import CheckpointStore  # noqa: E402
from learning_engine import KnowledgeStore  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402


class Stage4CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in (
            "RA_ONE_API_TOKEN",
            "RA_ONE_SANDBOX_BACKEND",
            "RA_ONE_SANDBOX_URL",
            "RA_ONE_SANDBOX_SECRET",
            "GEMINI_API_KEY",
            "GROQ_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
            "LOCAL_LLM_URL",
            "FREELLMAPI_ENABLED",
        ):
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _run_cli_capture(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = raone_cli.main(argv)
        raw = buf.getvalue().strip()
        return rc, json.loads(raw) if raw else {}

    def test_cli_init_tasks_stop_memory_providers_version(self) -> None:
        os.environ["GEMINI_API_KEY"] = "secret-gem-key-value-never-printed"
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "data", "ckpt.db")
            mem_db = os.path.join(tdir, "data", "mem.db")
            sup_dir = os.path.join(tdir, "data", "sup")
            ks_path = os.path.join(tdir, "data", "knowledge_store.json")

            rc_init, out_init = self._run_cli_capture([
                "init",
                "--workdir", tdir,
                "--db-path", db_path,
                "--memory-db", mem_db,
                "--supervisor-dir", sup_dir,
                "--json",
            ])
            self.assertEqual(rc_init, 0)
            self.assertTrue(out_init["ok"])
            self.assertTrue(os.path.isdir(os.path.join(tdir, "tools", "learned")))

            ckpt = CheckpointStore(db_path=db_path)
            rid1 = ckpt.create_run("task running")
            rid2 = ckpt.create_run("task finished")
            ckpt.finish_run(rid2, "done")

            rc_tasks, out_tasks = self._run_cli_capture(["tasks", "--db-path", db_path, "--outcome", "running", "--json"])
            self.assertEqual(rc_tasks, 0)
            self.assertEqual([r["run_id"] for r in out_tasks["runs"]], [rid1])

            rc_stop, out_stop = self._run_cli_capture(["stop", rid1, "--db-path", db_path, "--json"])
            self.assertEqual(rc_stop, 0)
            self.assertTrue(out_stop["cancelled"])
            self.assertTrue(ckpt.is_cancelled(rid1))

            rc_stop_missing, _ = self._run_cli_capture(["stop", "run_nonexistent", "--db-path", db_path, "--json"])
            self.assertEqual(rc_stop_missing, 1)

            mem = EpisodicMemoryStore(sqlite_path=mem_db)
            mem._record_local_sync("run_python", "fibonacci solver", "verified_run", "def fib(n): ...", 1.0, outcome="success")
            ks = KnowledgeStore(store_path=ks_path)
            ks.record_rule("python", "verified_run", "use memoization for fibonacci", quarantined=False)

            rc_mem, out_mem = self._run_cli_capture([
                "memory", "--query", "fibonacci", "--memory-db", mem_db, "--knowledge-path", ks_path, "--json"
            ])
            self.assertEqual(rc_mem, 0)
            self.assertEqual(len(out_mem["episodes"]), 1)
            self.assertEqual(len(out_mem["knowledge"]), 1)

            rc_prov, out_prov = self._run_cli_capture(["providers", "--json"])
            self.assertEqual(rc_prov, 0)
            self.assertNotIn("secret-gem-key-value-never-printed", json.dumps(out_prov))
            gem = next(p for p in out_prov["providers"] if p["name"] == "gemini")
            self.assertTrue(gem["configured"])

            rc_ver, out_ver = self._run_cli_capture(["version", "--json"])
            self.assertEqual(rc_ver, 0)
            self.assertEqual(out_ver["name"], "raone")

    def test_cli_doctor_strict_exit_6_and_healthy_exit_0_and_raone_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "doc.db")
            sup_dir = os.path.join(tdir, "sup")

            # Strict doctor fails with exit 6 when unconfigured
            rc_bad, out_bad = self._run_cli_capture([
                "doctor", "--db-path", db_path, "--supervisor-dir", sup_dir, "--strict", "--json"
            ])
            self.assertEqual(rc_bad, 6)
            self.assertFalse(out_bad["healthy"])
            self.assertGreater(len(out_bad["warnings"]), 0)

            # Configure valid runtime settings -> doctor passes with exit 0
            os.environ["RA_ONE_API_TOKEN"] = "token-123"
            os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
            os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
            os.environ["RA_ONE_SUPERVISOR_SECRET"] = "doctor-sup-secret-32-bytes!"
            os.environ["GEMINI_API_KEY"] = "gem-key"
            rc_ok, out_ok = self._run_cli_capture([
                "doctor", "--db-path", db_path, "--supervisor-dir", sup_dir, "--strict", "--json"
            ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_ok["healthy"])

            # Verify top-level raone.py wrapper invokes CLI cleanly
            proc = subprocess.run(
                [sys.executable, os.path.join(REPO_ROOT, "raone.py"), "version", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout)["name"], "raone")


if __name__ == "__main__":
    unittest.main()
