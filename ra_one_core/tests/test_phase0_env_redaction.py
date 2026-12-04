import io
import json
import logging
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cli import main as cli_main  # noqa: E402
from env_manager import check_env_status, init_env_file, load_environment  # noqa: E402
from redaction import RedactingLogFilter, redact_data, redact_secrets  # noqa: E402


class TestPhase0EnvAndRedaction(unittest.TestCase):
    def test_redaction_scrubs_tokens_headers_and_dicts(self) -> None:
        raw = (
            "Authorization: Bearer super_secret_token_999 "
            "groq=gsk_1234567890abcdef "
            "google=AIzaSyDummyKeyValue1234567890 "
            "tavily=tvly-dev1234567890"
        )
        scrubbed = redact_secrets(raw)
        self.assertNotIn("super_secret_token_999", scrubbed)
        self.assertNotIn("gsk_1234567890abcdef", scrubbed)
        self.assertNotIn("AIzaSyDummyKeyValue1234567890", scrubbed)
        self.assertNotIn("tvly-dev1234567890", scrubbed)

        d = redact_data({"api_key": "secret_val_abc", "tokens_used": 42, "nested": ["Bearer topsecret123"]})
        self.assertEqual(d["api_key"], "[REDACTED]")
        self.assertEqual(d["tokens_used"], 42)
        self.assertNotIn("topsecret123", d["nested"][0])

    def test_redacting_log_filter(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(RedactingLogFilter())
        logger = logging.getLogger("test.redaction.filter")
        logger.handlers.clear()
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.info("Sending Authorization: Bearer my_live_secret_token_123 with key gsk_testsecret123456")
        out = stream.getvalue()
        self.assertNotIn("my_live_secret_token_123", out)
        self.assertNotIn("gsk_testsecret123456", out)

    def test_env_precedence_and_zero_leak_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_env = tmp_path / ".env"
            ext_env = tmp_path / "external.env"

            repo_env.write_text(
                "RA_ONE_API_TOKEN=repo_tok_1234567890\n"
                "GROQ_API_KEY=gsk_repo_secret_123456\n"
                "RA_ONE_NET_MODE=strict\n",
                encoding="utf-8",
            )
            ext_env.write_text(
                "RA_ONE_API_TOKEN=ext_tok_1234567890\n"
                "RA_ONE_SANDBOX_SECRET=ext_sbx_1234567890\n",
                encoding="utf-8",
            )

            proc_env = {
                "RA_ONE_API_TOKEN": "process_tok_987654321",
                "RA_ONE_ENV_FILE": str(ext_env),
                "RA_ONE_SANDBOX_BACKEND": "subprocess",
                "RA_ONE_SUPERVISOR_REQUIRED": "false",
            }
            load_environment(repo_root=tmp_path, environ=proc_env)
            self.assertEqual(proc_env["RA_ONE_API_TOKEN"], "process_tok_987654321")
            self.assertEqual(proc_env["RA_ONE_SANDBOX_SECRET"], "ext_sbx_1234567890")
            self.assertEqual(proc_env["GROQ_API_KEY"], "gsk_repo_secret_123456")

            report = check_env_status(env=proc_env)
            serialized = json.dumps(report)
            self.assertNotIn("process_tok_987654321", serialized)
            self.assertNotIn("ext_sbx_1234567890", serialized)
            self.assertNotIn("gsk_repo_secret_123456", serialized)
            self.assertEqual(report["exit_code"], 2)  # optional missing (e.g. tavily/supabase)

            # Empty required token triggers exit code 3
            bad_report = check_env_status(env={"RA_ONE_SANDBOX_BACKEND": "remote", "RA_ONE_SUPERVISOR_REQUIRED": "true"})
            self.assertEqual(bad_report["exit_code"], 3)
            self.assertIn("RA_ONE_API_TOKEN", bad_report["required_missing"])
            self.assertIn("RA_ONE_SANDBOX_SECRET", bad_report["required_missing"])
            self.assertIn("RA_ONE_SUPERVISOR_SECRET", bad_report["required_missing"])

    def test_env_init_creates_0600_template_and_cli_env_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "custom.env"
            res = init_env_file(target_path=str(target))
            self.assertTrue(res["ok"])
            self.assertTrue(target.is_file())
            mode = stat.S_IMODE(target.stat().st_mode)
            self.assertEqual(mode, 0o600)

            rc = cli_main(["env", "check", "--env-file", str(target), "--json"])
            self.assertEqual(rc, 3)


if __name__ == "__main__":
    unittest.main()
