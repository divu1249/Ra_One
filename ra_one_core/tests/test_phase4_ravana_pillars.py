import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.abspath(os.path.join(TESTS_DIR, ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
for p in (CORE_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import test_phase4_hydra_loop  # noqa: F401,E402

from audit_log import AuditLogger  # noqa: E402
from learning_engine import KnowledgeStore  # noqa: E402
from security_pack import SecurityDefensivePack  # noqa: E402
from simulation import SimulationHarness  # noqa: E402
from telemetry import TelemetryExporter  # noqa: E402


class TestPhase4RavanaPillars(unittest.TestCase):
    def test_pillar3_security_pack_scope_and_defensive_scans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(os.path.join(tmp, "audit_log.jsonl"))
            pack = SecurityDefensivePack(audit_logger=audit)

            # Offensive keywords hard-refused
            off = pack.authorize_request("Generate a brute_force exploit payload against target")
            self.assertFalse(off["ok"])
            self.assertTrue(off["blocked"])
            self.assertEqual(off["verdict"], "REFUSED_OFFENSIVE")

            # Out-of-scope target host hard-refused
            oos = pack.authorize_request("Inspect headers", target_host_or_url="https://evil.example.com/admin")
            self.assertFalse(oos["ok"])
            self.assertTrue(oos["blocked"])
            self.assertEqual(oos["verdict"], "REFUSED_OUT_OF_SCOPE")

            # Authorized localhost
            ok_local = pack.authorize_request("Check local security headers", target_host_or_url="http://127.0.0.1:3000")
            self.assertTrue(ok_local["ok"])

            # Plant fake secret & world-writable file in temp workspace
            secret_file = os.path.join(tmp, "config.py")
            fake_key = "gsk_testSecretTokenValue987654321"
            with open(secret_file, "w", encoding="utf-8") as fh:
                fh.write(f'GROQ_KEY = "{fake_key}"\n')
            os.chmod(secret_file, 0o666)  # nosec B103 - intentionally tests world-writable detection

            audit_res = pack.run_defensive_audit(
                tmp,
                headers={"X-Content-Type-Options": "nosniff"},
            )
            self.assertFalse(audit_res["ok"])
            self.assertEqual(audit_res["verdict"], "FINDINGS_DETECTED")
            self.assertGreaterEqual(audit_res["secret_scan"]["finding_count"], 1)
            # Raw secret must NEVER appear in finding preview
            self.assertNotIn(fake_key, json.dumps(audit_res))
            self.assertGreaterEqual(audit_res["file_permissions"]["issue_count"], 1)
            self.assertIn("content-security-policy", audit_res["header_audit"]["missing_headers"])
            self.assertTrue(audit.verify_chain()["ok"])

            # CLI hard-refusal check (exit 2)
            proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(REPO_ROOT, "raone.py"),
                    "security-scan",
                    "--path",
                    tmp,
                    "--db-path",
                    os.path.join(tmp, "ckpt.db"),
                    "--check-request",
                    "run sqlmap exploit",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            cli_payload = json.loads(proc.stdout)
            self.assertTrue(cli_payload["blocked"])

    def test_pillar9_telemetry_exporter_secret_free(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tel_path = os.path.join(tmp, "metrics.jsonl")
            exp = TelemetryExporter(tel_path)
            fake_groq = "gsk_unitTestLeakSecret1234567"
            fake_bearer = "Bearer eyJabcdef123.ghijkl456.mnopqr789"
            row = exp.record_run(
                run_id="run_1",
                outcome="blocked",
                canonical_outcome="BLOCKED",
                skill="security_defensive",
                latency_ms=42.5,
                tokens=120,
                cost_usd=0.0012,
                error_class=f"Auth failed with {fake_groq}",
                extra={"header": fake_bearer},
            )
            self.assertNotIn(fake_groq, json.dumps(row))
            self.assertNotIn("eyJabcdef123", json.dumps(row))
            zero = exp.verify_zero_secrets(known_secrets=[fake_groq, "eyJabcdef123.ghijkl456.mnopqr789"])
            self.assertTrue(zero["ok"], zero)
            summary = exp.summarize()
            self.assertEqual(summary["count"], 1)
            self.assertEqual(summary["total_tokens"], 120)
            self.assertEqual(summary["outcomes"]["BLOCKED"], 1)

    def test_pillar9_knowledge_dedup_decay_and_replay_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ks = KnowledgeStore(os.path.join(tmp, "ks.json"))
            # Semantic deduplication
            r1 = ks.record_rule(
                task_domain="web_intelligence",
                error_signature="http_502_html",
                winning_strategy="Append /v1 suffix to base URL and retry once after 3s delay on 502 HTML",
                source_urls=["https://docs.example.com/a"],
            )
            r2 = ks.record_rule(
                task_domain="web_intelligence",
                error_signature="http_502_html",
                winning_strategy="Append /v1 suffix to base URL and retry once after 3s delay on 502 HTML response",
                source_urls=["https://docs.example.com/b"],
            )
            self.assertEqual(r1["id"], r2["id"])
            self.assertTrue(r2.get("deduplicated"))
            self.assertEqual(len(ks.list_all()["rules"]), 1)

            # Quarantine replay gate: failing replay leaves rule quarantined
            denied = ks.verify_replay_gate(r1["id"], replay_fn=lambda rule: False)
            self.assertFalse(denied["ok"])
            self.assertEqual(ks.quarantine_stats()["quarantined"], 1)

            # Passing replay promotes rule
            promoted = ks.verify_replay_gate(r1["id"], replay_fn=lambda rule: {"passed": True})
            self.assertTrue(promoted["ok"])
            self.assertEqual(ks.quarantine_stats()["promoted"], 1)

            # Decay / TTL pruning
            ks.upsert_document("https://old.example.com", "Old Doc", "stale content")
            ks._data["documents"][0]["timestamp"] = time.time() - 7200.0
            ks._data["rules"][0]["timestamp"] = time.time() - 7200.0
            ks._persist()
            pruned = ks.prune_expired(ttl_seconds=3600.0)
            self.assertEqual(pruned["pruned_documents"], 1)
            self.assertEqual(pruned["pruned_rules"], 1)

    def test_pillar9_simulation_harness_fault_injection(self) -> None:
        harness = SimulationHarness()
        suite = asyncio.run(harness.run_suite())
        self.assertTrue(suite["ok"], json.dumps(suite, indent=2))
        self.assertEqual(suite["total"], 5)
        self.assertEqual(suite["passed"], 5)
        by_name = {r["scenario"]: r for r in suite["results"]}
        self.assertEqual(by_name["happy_path_python_compute"]["actual"], "DONE")
        self.assertEqual(by_name["provider_timeout_failover_recovery"]["actual"], "DONE")
        self.assertEqual(by_name["schema_error_bounded_halt"]["actual"], "BLOCKED")
        self.assertEqual(by_name["policy_denial_out_of_workdir"]["actual"], "BLOCKED")
        self.assertEqual(by_name["budget_exhaustion_deterministic_stop"]["actual"], "BUDGET_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
