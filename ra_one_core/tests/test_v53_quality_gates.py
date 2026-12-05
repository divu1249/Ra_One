import os
import sqlite3
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
for p in (CORE_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from hydra_router import ProviderHTTPStatusError, RequestLevelError  # noqa: E402
from media import MediaEngine  # noqa: E402
import scripts.check_secrets as check_secrets  # noqa: E402
import scripts.run_gates as run_gates  # noqa: E402


class V53QualityGatesTests(unittest.TestCase):
    def test_c1_media_engine_sqlite_identifier_quoting_handles_adversarial_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "sample.db")
            conn = sqlite3.connect(db_path)
            try:
                conn.execute('CREATE TABLE "odd""name" (id INTEGER PRIMARY KEY, val TEXT)')
                conn.execute('INSERT INTO "odd""name" (id, val) VALUES (1, \'ok\')')
                conn.commit()
            finally:
                conn.close()

            me = MediaEngine(workdir=tmp)
            inspected = me.inspect_file(db_path)
            self.assertEqual(inspected["kind"], "sqlite")
            self.assertEqual(inspected["tables"], ['odd"name'])
            self.assertEqual(inspected["schema"]['odd"name']["rows"], 1)
            self.assertEqual(inspected["schema"]['odd"name']["columns"], ["id", "val"])

    def test_c1_typed_http_errors_and_zero_ast_hygiene_issues(self) -> None:
        err = ProviderHTTPStatusError("rate limited", status_code=429, retry_after=12.5)
        self.assertEqual(err.status_code, 429)
        self.assertEqual(err.retry_after, 12.5)

        req_err = RequestLevelError("bad schema", status_code=400)
        self.assertEqual(req_err.status_code, 400)

        hygiene = run_gates._run_ast_hygiene()
        self.assertEqual(hygiene["status"], "Verified", hygiene.get("issues"))
        self.assertEqual(hygiene["issue_count"], 0, hygiene.get("issues"))

    def test_c2_run_gates_reports_not_green_on_blocked_partial_or_untested(self) -> None:
        all_ok = run_gates.compute_overall_summary(
            {
                "compileall": {"status": "Verified"},
                "ruff": {"status": "Verified"},
                "python_unittest": {"status": "Verified"},
            }
        )
        self.assertTrue(all_ok["overall_green"])
        self.assertEqual(all_ok["overall_status"], "GREEN")

        blocked = run_gates.compute_overall_summary(
            {
                "compileall": {"status": "Verified"},
                "ruff": {"status": "Blocked", "blocker": "missing ruff"},
            }
        )
        self.assertFalse(blocked["overall_green"])
        self.assertEqual(blocked["overall_status"], "NOT GREEN")
        self.assertEqual(blocked["blocked_gates"], ["ruff"])

        partial = run_gates.compute_overall_summary(
            {
                "compileall": {"status": "Verified"},
                "python_unittest": {"status": "Partially verified"},
            }
        )
        self.assertFalse(partial["overall_green"])
        self.assertEqual(partial["overall_status"], "NOT GREEN")
        self.assertEqual(partial["partially_verified_gates"], ["python_unittest"])

        untested = run_gates.compute_overall_summary(
            {
                "compileall": {"status": "Verified"},
                "docker_smoke": {"status": "Implemented but untested"},
            }
        )
        self.assertFalse(untested["overall_green"])
        self.assertEqual(untested["overall_status"], "NOT GREEN")
        self.assertEqual(untested["untested_gates"], ["docker_smoke"])

    def test_c2_check_secrets_reports_scan_mode_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_file = os.path.join(tmp, "clean.py")
            with open(ok_file, "w", encoding="utf-8") as fh:
                fh.write("X = 1\n")
            res = check_secrets.scan_repository(tmp)
            self.assertTrue(res["ok"])
            self.assertIn("workspace walk", str(res["scan_mode"]))


if __name__ == "__main__":
    unittest.main()
