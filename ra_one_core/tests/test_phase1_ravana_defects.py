import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import test_phase4_hydra_loop  # noqa: F401,E402

import cli as raone_cli  # noqa: E402
from adapters import GPIOAdapter, SafeHTTPAdapter, SerialUARTAdapter, WorkdirFilesystemAdapter  # noqa: E402
from egress import check_egress_policy  # noqa: E402
from hardware_watchdog import ActuatorController, HardwareWatchdog, MockESP32Watchdog, cut_actuators  # noqa: E402
from hydra_router import GatewayBudgetExhaustedError, HydraRouter  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from schemas import AcceptanceCheck, AcceptanceSpec  # noqa: E402
from supervisor import (  # noqa: E402
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    SupervisorIPCClient,
    SupervisorIPCServer,
    SupervisorSecurityError,
    default_lease_seconds,
    resolve_supervisor_secret,
    sign_supervisor_command,
    verify_signed_command,
    write_signed_kill_command,
)
from tools_policy import PolicyContext, PolicyEngine  # noqa: E402
from verifiers import DeterministicVerifier  # noqa: E402
from web_engine import WebIntelligenceEngine  # noqa: E402


class Phase1RavanaDefectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in (
            "GEMINI_API_KEY",
            "GROQ_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
            "LOCAL_LLM_URL",
            "FREELLMAPI_ENABLED",
            "RA_ONE_SUPERVISOR_SECRET",
            "RA_ONE_APPROVAL_SECRET",
            "RA_ONE_SUPERVISOR_REQUIRED",
            "RA_ONE_SUPERVISOR_SOCKET",
            "RA_ONE_ALLOWED_NET_DOMAINS",
            "RA_ONE_NET_MODE",
        ):
            os.environ.pop(k, None)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_d1_verifier_hardening_model_allowlist_command_scrubbing_redos_and_http_egress(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            verifier = DeterministicVerifier(workdir=tdir, allowed_domains={"docs.python.org"})

            # 1. Model-proposed command_exit_zero / http_check rejected
            res_cmd_prop = asyncio.run(
                verifier.verify(
                    spec=None,
                    generated_code="x = 1",
                    execution_output="",
                    exit_code=0,
                    traceback_text="",
                    proposed_verifier=AcceptanceCheck(kind="command_exit_zero", expected="python3 -V"),
                )
            )
            self.assertFalse(res_cmd_prop.passed)
            self.assertEqual(res_cmd_prop.error_class, "safety")

            # 2. Model-proposed python_assert caps confidence at medium (never high)
            res_prop_ok = asyncio.run(
                verifier.verify(
                    spec=None,
                    generated_code="def f(x):\n    return x + 1",
                    execution_output="",
                    exit_code=0,
                    traceback_text="",
                    proposed_verifier=AcceptanceCheck(kind="python_assert", code="assert f(1) == 2"),
                )
            )
            self.assertTrue(res_prop_ok.passed)
            self.assertEqual(res_prop_ok.confidence, "medium")

            # 3. Caller-supplied command_exit_zero rejects inline exec flags (-c, -Ic, -m, --command)
            for bad_cmd in ("python3 -c 'print(1)'", "python3 -Ic 'import os'", "python3 -m http.server", "python3 --command=x"):
                spec_bad = AcceptanceSpec(checks=[AcceptanceCheck(kind="command_exit_zero", expected=bad_cmd)], require_executable_check=True)
                res_bad = asyncio.run(verifier.verify(spec_bad, "", "", 0, ""))
                self.assertFalse(res_bad.passed, f"Expected '{bad_cmd}' to be rejected")
                self.assertEqual(res_bad.error_class, "safety")

            # 4. Contained script under command_exit_zero gets scrubbed env (no GEMINI_API_KEY)
            os.environ["GEMINI_API_KEY"] = "leak-probe-key-12345"
            probe_script = os.path.join(tdir, "check_env.py")
            with open(probe_script, "w", encoding="utf-8") as f:
                f.write("import os, sys\nsys.exit(1 if 'GEMINI_API_KEY' in os.environ else 0)\n")
            spec_env = AcceptanceSpec(checks=[AcceptanceCheck(kind="command_exit_zero", expected="python3 check_env.py")], require_executable_check=True)
            res_env = asyncio.run(verifier.verify(spec_env, "", "", 0, ""))
            self.assertTrue(res_env.passed, res_env.failure_summary)

            # 5. ReDoS pattern fails fast (<3s) in isolated worker
            evil_txt = os.path.join(tdir, "redos.txt")
            with open(evil_txt, "w", encoding="utf-8") as f:
                f.write("a" * 28 + "!")
            spec_redos = AcceptanceSpec(
                checks=[AcceptanceCheck(kind="file_regex", target="redos.txt", expected=r"^(a+)+$", timeout_seconds=1)],
                require_executable_check=True,
            )
            t0 = time.monotonic()
            res_redos = asyncio.run(verifier.verify(spec_redos, "", "", 0, ""))
            elapsed = time.monotonic() - t0
            self.assertFalse(res_redos.passed)
            self.assertLess(elapsed, 4.0)
            self.assertIn("timed out", res_redos.failure_summary.lower())

            # 6. http_check respects egress allowlist
            spec_http = AcceptanceSpec(
                checks=[AcceptanceCheck(kind="http_check", target="https://unlisted.example.org/health")],
                require_executable_check=True,
            )
            res_http = asyncio.run(verifier.verify(spec_http, "", "", 0, ""))
            self.assertFalse(res_http.passed)
            self.assertEqual(res_http.error_class, "safety")

    def test_d2_d3_d8_supervisor_fail_closed_anti_replay_ipc_and_user_drop(self) -> None:
        # D2: default RA_ONE_SUPERVISOR_REQUIRED=true fails closed when unset
        with self.assertRaises(SupervisorSecurityError):
            resolve_supervisor_secret()

        secret = b"phase1-supervisor-secret-32-bytes"
        with tempfile.TemporaryDirectory() as tdir:
            nonces_path = os.path.join(tdir, "used_nonces.json")
            now = 1_700_000_000.0
            valid_nonce = "abc123456789"
            sig = sign_supervisor_command("KILL", "halt", now, secret, nonce=valid_nonce)
            good_payload = {"command": "KILL", "reason": "halt", "ts": now, "nonce": valid_nonce, "sig": sig}

            # D3: stale, future, missing nonce, forged sig rejected
            self.assertFalse(verify_signed_command(good_payload, "KILL", secret, max_age_seconds=300, now=now + 301))
            self.assertFalse(verify_signed_command(good_payload, "KILL", secret, max_future_skew_seconds=30, now=now - 31))
            self.assertFalse(verify_signed_command({**good_payload, "nonce": ""}, "KILL", secret, now=now))
            self.assertFalse(verify_signed_command({**good_payload, "sig": "0" * 64}, "KILL", secret, now=now))

            # Single-use nonce accepted once, rejected on replay
            self.assertTrue(verify_signed_command(good_payload, "KILL", secret, nonce_store_path=nonces_path, consume_nonce=True, now=now + 1))
            self.assertFalse(verify_signed_command(good_payload, "KILL", secret, nonce_store_path=nonces_path, consume_nonce=True, now=now + 2))

            # D2: IPC server owned by supervisor process, client has zero supervisor secret in env
            sock_path = os.path.join(tdir, "sup.sock")
            os.environ["RA_ONE_SUPERVISOR_SECRET"] = "sup-only-secret"
            sup = Supervisor(config=SupervisorConfig(state_dir=tdir, lease_seconds=default_lease_seconds()))
            self.assertGreaterEqual(sup.config.lease_seconds, 70.0)
            srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request)
            srv.start()
            try:
                os.environ.pop("RA_ONE_SUPERVISOR_SECRET", None)
                cli_ipc = SupervisorIPCClient(socket_path=sock_path)
                hb_res = cli_ipc.send_heartbeat(run_id="run_ipc_1", seq=1, step="actor", cost_usd=0.01, tokens_used=20)
                self.assertTrue(hb_res["ok"])
                self.assertFalse(hb_res["killed"])
                st_res = cli_ipc.query_status()
                self.assertTrue(st_res["ok"])
                self.assertEqual(st_res["status"]["heartbeat"]["run_id"], "run_ipc_1")
            finally:
                srv.stop()

            # D8: non-root supervise_command(..., user=...) must fail closed instead of silently ignoring
            if os.geteuid() != 0:
                with self.assertRaises(SupervisorSecurityError):
                    sup.supervise_command([sys.executable, "-c", "print(1)"], user="nobody")

    def test_d4_gateway_budget_enforcement_and_background_heartbeat(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-d4-key"
        os.environ["RA_ONE_SUPERVISOR_SECRET"] = "d4-sup-secret"
        router = HydraRouter()
        router.register_budget_scope("run_cap_test", max_tokens=50, max_usd=0.01)

        async def _ok_gem(*_args, **_kwargs):
            return '{"ok": true}', 60, "gemini-2.5-flash", 10

        with patch.object(router, "_call_gemini", side_effect=_ok_gem):
            first = asyncio.run(
                router.complete(
                    [{"role": "user", "content": "step 1"}],
                    budget_scope_id="run_cap_test",
                )
            )
            self.assertEqual(first.tokens_estimated, 60)
            with self.assertRaises(GatewayBudgetExhaustedError):
                asyncio.run(
                    router.complete(
                        [{"role": "user", "content": "step 2"}],
                        budget_scope_id="run_cap_test",
                    )
                )

        # Verify slow Hydra completion (> lease if no bg heartbeat) keeps monotonic heartbeat alive
        with tempfile.TemporaryDirectory() as tdir:
            sup_dir = os.path.join(tdir, "sup")
            db_path = os.path.join(tdir, "hb.db")
            os.environ["RA_ONE_HEARTBEAT_INTERVAL_SECONDS"] = "0.2"
            os.environ["HYDRA_DEADLINE_SECONDS"] = "5"
            os.environ["SANDBOX_TIMEOUT_SECONDS"] = "5"

            async def _slow_actor(*_args, **_kwargs):
                await asyncio.sleep(0.65)
                return (
                    '```json\n{"thought":"ok","plan":["p"],"action":"run_python"}\n```\n'
                    '```python\nassert 1 == 1\n```',
                    15,
                    "gemini-2.5-flash",
                    10,
                )

            rtr_slow = HydraRouter()
            with patch.object(rtr_slow, "_call_gemini", side_effect=_slow_actor):
                res = asyncio.run(
                    raone_cli.execute_task_once(
                        task="Slow LLM step",
                        acceptance=AcceptanceSpec(checks=[AcceptanceCheck(kind="python_assert", code="assert 1 == 1")], require_executable_check=True),
                        db_path=db_path,
                        supervisor_dir=sup_dir,
                        workdir=tdir,
                        router=rtr_slow,
                    )
                )
            self.assertEqual(res["outcome"], "done", res)
            with open(os.path.join(sup_dir, "heartbeat.json"), "r", encoding="utf-8") as f:
                hb = json.load(f)
            self.assertGreaterEqual(int(hb.get("seq", 0)), 2)

    def test_d5_cut_actuators_none_false_and_serial_ack_and_gpio_safe_states(self) -> None:
        self.assertEqual(cut_actuators(None, None)["cutoff"], False)
        secret = b"d5-wd-secret-32-bytes-key-alpha!"
        mcu = MockESP32Watchdog(secret=secret, max_missed=2)
        wd = HardwareWatchdog(transport=mcu, secret=secret, max_missed=2)
        self.assertTrue(wd.pulse())
        boot_after = mcu.simulate_mcu_reboot()
        self.assertEqual(boot_after, 2)
        self.assertFalse(mcu.relays_energized)

        ctrl = ActuatorController(watchdog=wd, safe_pin_states={18: 0})
        gpio = GPIOAdapter(controller=ctrl, safe_states={18: 0})
        uart_bad = SerialUARTAdapter(controller=ctrl, require_ack=True, ack_fn=lambda _p, _m: "ERR:NACK")
        self.assertFalse(uart_bad.send("/dev/ttyUSB0", "MOVE")["ok"])
        uart_ok = SerialUARTAdapter(controller=ctrl, require_ack=True, ack_fn=lambda _p, _m: "ACK:OK")
        self.assertTrue(uart_ok.send("/dev/ttyUSB0", "MOVE")["ok"])
        self.assertTrue(gpio.emergency_stop()["cutoff"])

    def test_d6_unified_strict_egress_default_deny_and_open_research(self) -> None:
        ok_default, reason_default = check_egress_policy(None, is_search=True)
        self.assertFalse(ok_default)
        self.assertIn("strict", reason_default.lower())

        pol = PolicyEngine()
        ctx_strict = PolicyContext(workdir=".")
        self.assertFalse(pol.authorize("web_search", {"query": "python docs"}, ctx_strict).allowed)
        self.assertFalse(pol.authorize("research_topic", {"query": "python docs"}, ctx_strict).allowed)
        self.assertFalse(pol.authorize("scrape_url", {"url": "https://example.com"}, ctx_strict).allowed)
        self.assertFalse(pol.authorize("http_get", {"url": "https://example.com"}, ctx_strict).allowed)

        ctx_allow = PolicyContext(workdir=".", allowed_domains=("duckduckgo.com", "docs.python.org"))
        self.assertTrue(pol.authorize("web_search", {"query": "python docs"}, ctx_allow).allowed)
        self.assertTrue(pol.authorize("http_get", {"url": "https://docs.python.org/3/"}, ctx_allow).allowed)
        self.assertFalse(pol.authorize("http_get", {"url": "https://evil.example.org/"}, ctx_allow).allowed)

        ctx_open = PolicyContext(workdir=".", net_mode="open-research")
        self.assertTrue(pol.authorize("web_search", {"query": "python docs"}, ctx_open).allowed)
        self.assertTrue(pol.authorize("http_get", {"url": "https://docs.python.org/3/"}, ctx_open).allowed)

        http = SafeHTTPAdapter()
        ok_http, _, err_http = asyncio.run(http.get("https://example.com/a"))
        self.assertFalse(ok_http)
        self.assertIn("strict", err_http.lower())

        web = WebIntelligenceEngine()
        sr = asyncio.run(web.scrape_url("https://example.com/b"))
        self.assertFalse(sr.ok)
        self.assertEqual(sr.tier_used, "blocked")

    def test_d7_single_use_args_bound_expiring_confirmation(self) -> None:
        pol = PolicyEngine()
        ctx = PolicyContext(workdir=".", allow_hardware=True, allowed_pins=(18,))
        ctx.confirm_call("gpio_write", {"pin": 18, "value": 1}, ttl_seconds=10.0, now=1000.0)

        # Different argument rejected WITHOUT burning grant
        d_wrong_args = pol.authorize("gpio_write", {"pin": 18, "value": 0}, ctx, now=1001.0)
        self.assertFalse(d_wrong_args.allowed)

        # Exact match allowed ONCE
        d_ok = pol.authorize("gpio_write", {"pin": 18, "value": 1}, ctx, now=1002.0)
        self.assertTrue(d_ok.allowed)

        # Replay with identical args rejected
        d_replay = pol.authorize("gpio_write", {"pin": 18, "value": 1}, ctx, now=1003.0)
        self.assertFalse(d_replay.allowed)
        self.assertIn("REPLAY", d_replay.reason)

        # Expired confirmation rejected
        ctx.confirm_call("gpio_write", {"pin": 18, "value": 1}, ttl_seconds=5.0, now=2000.0)
        d_exp = pol.authorize("gpio_write", {"pin": 18, "value": 1}, ctx, now=2006.0)
        self.assertFalse(d_exp.allowed)
        self.assertIn("EXPIRED", d_exp.reason)

    def test_d9_tier_b_e2e_promotion_broken_candidate_auto_reverts(self) -> None:
        os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
        os.environ["RA_ONE_APPROVAL_SECRET"] = "d9-approval-secret-32-bytes!"
        with tempfile.TemporaryDirectory() as tdir:
            with open(os.path.join(tdir, "schemas.py"), "w", encoding="utf-8") as f:
                f.write("VAL = 1\n")
            mut = MutationEngine(base_dir=tdir)
            rel_mgr = ReleaseManager(releases_root=os.path.join(tdir, ".raone_releases"))
            rel_mgr.register_baseline(tdir, release_name="v1")
            v1_path = rel_mgr.current_release()

            # Broken candidate fails canary check -> rejected before flipping symlink
            res = mut.promote_tier_b_e2e(
                "schemas.py",
                "VAL = 999\n",
                release_manager=rel_mgr,
                health_check_fn=lambda _p: True,
                releases_root=rel_mgr.releases_root,
                canary_code="assert False, 'canary failed'\n",
            )
            self.assertFalse(res["ok"])
            self.assertEqual(rel_mgr.current_release(), v1_path)

            # Good candidate whose post-flip health check fails -> auto-reverts to v1
            res_post = mut.promote_tier_b_e2e(
                "schemas.py",
                "VAL = 2\n",
                release_manager=rel_mgr,
                health_check_fn=lambda _p: False,
                releases_root=rel_mgr.releases_root,
                canary_code="assert True\n",
            )
            self.assertFalse(res_post["ok"])
            self.assertTrue(res_post.get("reverted"))
            self.assertEqual(rel_mgr.current_release(), v1_path)

    def test_d11_protected_hud_lock_and_workdir_undo_journal(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            hud_dir = os.path.join(tdir, "ra_one_terminal", "src")
            os.makedirs(hud_dir, exist_ok=True)
            app_tsx = os.path.join(hud_dir, "App.tsx")
            with open(app_tsx, "w", encoding="utf-8") as f:
                f.write("// ORIGINAL HUD\n")

            pol = PolicyEngine()
            ctx = PolicyContext(workdir=tdir, allow_workdir_write=True)
            self.assertFalse(pol.authorize("fs_write_workdir", {"target_file": "ra_one_terminal/src/App.tsx", "content": "hacked"}, ctx).allowed)

            fs = WorkdirFilesystemAdapter(workdir=tdir)
            ok_hud, _, _ = fs.write_text("ra_one_terminal/src/App.tsx", "hacked")
            self.assertFalse(ok_hud)

            # Workdir write + undo restores original content and removes newly created files
            ok_w1, _, err_w1 = fs.write_text("notes/plan.txt", "v1\n")
            self.assertTrue(ok_w1, err_w1)
            ok_w2, _, err_w2 = fs.write_text("notes/plan.txt", "v2\n")
            self.assertTrue(ok_w2, err_w2)
            with open(os.path.join(tdir, "notes", "plan.txt"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "v2\n")

            self.assertEqual(raone_cli.main(["undo", "--count", "1", "--workdir", tdir, "--json"]), 0)
            with open(os.path.join(tdir, "notes", "plan.txt"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "v1\n")

            self.assertEqual(raone_cli.main(["undo", "--count", "1", "--workdir", tdir, "--json"]), 0)
            self.assertFalse(os.path.exists(os.path.join(tdir, "notes", "plan.txt")))

    def test_d12_ci_workflow_package_start_and_dev_requirements_present(self) -> None:
        pkg = json.loads(Path(REPO_ROOT, "package.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg["scripts"]["start"], "NODE_ENV=production tsx server.ts")
        self.assertTrue(Path(REPO_ROOT, "ra_one_core", "requirements-dev.txt").is_file())
        ci_txt = Path(REPO_ROOT, ".github", "workflows", "ci.yml").read_text(encoding="utf-8")
        self.assertIn("pytest -q ra_one_core/tests", ci_txt)
        self.assertIn("compileall", ci_txt)


if __name__ == "__main__":
    unittest.main()
