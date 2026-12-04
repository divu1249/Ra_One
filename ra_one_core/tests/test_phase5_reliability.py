import asyncio
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

# Ensure stdlib test shims are available if optional packages aren't installed
import test_phase4_hydra_loop  # noqa: F401,E402

import cli as raone_cli  # noqa: E402
from agent_graph import build_agent_graph  # noqa: E402
from checkpoint_store import CheckpointStore  # noqa: E402
from hardware_watchdog import ActuatorController, HardwareWatchdog, MockESP32Watchdog  # noqa: E402
from hydra_router import HydraRouter  # noqa: E402
from learning_engine import KnowledgeStore  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from schemas import AcceptanceCheck, AcceptanceSpec  # noqa: E402
from supervisor import (  # noqa: E402
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    write_heartbeat,
    write_signed_kill_command,
)
from tools_policy import PolicyContext, PolicyEngine  # noqa: E402


async def _run_graph_linear(graph, initial_state: dict) -> dict:
    """Drive compiled LangGraph OR fallback _FakeCompiledGraph deterministically in stdlib-only containers."""
    if not hasattr(graph, "_nodes"):
        return await graph.ainvoke(initial_state)

    nodes = graph._nodes
    state = dict(initial_state)
    state.update(await nodes["retrieve_memory"](state))
    for _ in range(int(state.get("max_iterations", 5)) + 3):
        state.update(await nodes["actor"](state))
        if state.get("status") in ("killed", "budget_halted", "blocked"):
            state.update(await nodes["critic"](state))
            break
        state.update(await nodes["sandbox"](state))
        if state.get("status") == "web_gathered" and int(state.get("iteration_count", 0)) < int(state.get("max_iterations", 5)):
            continue
        state.update(await nodes["critic"](state))
        if state.get("status") == "approved":
            state.update(await nodes["write_memory"](state))
            break
        if state.get("status") in ("halted", "budget_halted", "killed", "blocked"):
            break
        if int(state.get("iteration_count", 0)) >= int(state.get("max_iterations", 5)):
            break
    return state


class Phase5ReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "LOCAL_LLM_URL", "FREELLMAPI_ENABLED"):
            os.environ.pop(k, None)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_checkpointing_crash_and_resume_preserves_state_and_history(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "ckpts.db")
            mem_db = os.path.join(tdir, "mem.db")
            ckpt = CheckpointStore(db_path=db_path)
            mem = EpisodicMemoryStore(sqlite_path=mem_db)
            router = HydraRouter()
            acceptance = AcceptanceSpec(
                checks=[AcceptanceCheck(kind="file_contains", target="out.txt", expected="RESUMED_OK")],
                require_executable_check=True,
            )

            run_id = ckpt.create_run(
                task="Write out.txt with RESUMED_OK",
                acceptance=acceptance.model_dump(),
                initial_state={"iteration_count": 0, "tokens_used": 0},
            )

            calls = {"n": 0}

            async def _actor_crash_on_step1(*_args, **_kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    # Step 1 writes wrong content so verifier rejects and checkpoints iteration 1
                    payload = (
                        '```json\n{"thought":"attempt 1","plan":["write","verify"],"action":"fs_write_workdir","target_file":"out.txt"}\n```\n'
                        '```python\nWRONG_CONTENT\n```'
                    )
                    return payload, 40, "gemini-2.5-flash", 10
                # Resumed Step 2 writes exact expected content
                payload = (
                    '```json\n{"thought":"attempt 2","plan":["write","verify"],"action":"fs_write_workdir","target_file":"out.txt"}\n```\n'
                    '```python\nRESUMED_OK\n```'
                )
                return payload, 35, "gemini-2.5-flash", 9

            async def _noop_emit(_t, _c):
                return None

            pol_ctx = PolicyContext(workdir=tdir, allow_workdir_write=True)
            graph1 = build_agent_graph(
                router=router,
                memory=mem,
                emit=_noop_emit,
                mutation_engine=MutationEngine(base_dir=tdir),
                acceptance=acceptance,
                policy_context=pol_ctx,
                checkpoint_store=ckpt,
                run_id=run_id,
            )

            # Simulate crash during actor call #2 (after iteration 1 was checkpointed)
            with patch.object(router, "_call_gemini", side_effect=[
                asyncio.Future() if False else (
                    '```json\n{"thought":"attempt 1","plan":["write","verify"],"action":"fs_write_workdir","target_file":"out.txt"}\n```\n'
                    '```python\nWRONG_CONTENT\n```',
                    40,
                    "gemini-2.5-flash",
                    10,
                ),
                RuntimeError("SIMULATED_PROCESS_CRASH"),
            ]):
                if hasattr(graph1, "_nodes"):
                    st = {"run_id": run_id, "task": "Write out.txt with RESUMED_OK", "max_iterations": 4}
                    st.update(asyncio.run(graph1._nodes["retrieve_memory"](st)))
                    st.update(asyncio.run(graph1._nodes["actor"](st)))
                    st.update(asyncio.run(graph1._nodes["sandbox"](st)))
                    st.update(asyncio.run(graph1._nodes["critic"](st)))
                    self.assertEqual(st["iteration_count"], 1)

            # Fresh CheckpointStore instance loads checkpoint from disk after crash
            ckpt2 = CheckpointStore(db_path=db_path)
            loaded = ckpt2.load_checkpoint(run_id)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["iteration_count"], 1)
            self.assertEqual(loaded["tokens_used"], 40)
            self.assertTrue(len(loaded["state"]["messages_history"]) >= 2)

            # Resume from checkpoint: continues from iteration 1 -> iteration 2 and passes!
            router2 = HydraRouter()
            graph2 = build_agent_graph(
                router=router2,
                memory=mem,
                emit=_noop_emit,
                mutation_engine=MutationEngine(base_dir=tdir),
                acceptance=AcceptanceSpec.model_validate(loaded["acceptance"]),
                policy_context=pol_ctx,
                checkpoint_store=ckpt2,
                run_id=run_id,
            )
            resumed_state = dict(loaded["state"])
            resumed_state["run_id"] = run_id
            resumed_state["task"] = loaded["task"]
            resumed_state["max_iterations"] = 4

            with patch.object(router2, "_call_gemini", side_effect=_actor_crash_on_step1):
                calls["n"] = 1  # Next call produces RESUMED_OK
                final_state = asyncio.run(_run_graph_linear(graph2, resumed_state))

            self.assertEqual(final_state["status"], "verified")
            self.assertEqual(final_state["outcome"], "done")
            self.assertEqual(final_state["confidence"], "high")
            self.assertEqual(final_state["iteration_count"], 2)

    def test_real_subprocess_sigkill_and_cli_resume(self) -> None:
        """D10: Spawn real CLI subprocess, SIGKILL it mid-run after checkpoint 1, then resume to completion."""
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "sigkill_resume.db")
            sup_dir = os.path.join(tdir, "sup")
            acc_file = os.path.join(tdir, "acc.json")
            with open(acc_file, "w", encoding="utf-8") as f:
                json.dump(
                    {"checks": [{"kind": "file_contains", "target": "out.txt", "expected": "SIGKILL_RESUMED_OK"}], "require_executable_check": True},
                    f,
                )

            repo_root = os.path.abspath(os.path.join(CORE_DIR, ".."))
            call_state = {"count": 0}
            second_call_arrived = threading.Event()

            class _LocalLLMHandler(BaseHTTPRequestHandler):
                def log_message(self, _fmt, *_args):
                    return None

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0") or "0")
                    _ = self.rfile.read(length)
                    call_state["count"] += 1
                    n = call_state["count"]
                    if n == 1:
                        content = (
                            '```json\n{"thought":"attempt 1","plan":["write"],"action":"fs_write_workdir","target_file":"out.txt"}\n```\n'
                            '```python\nWRONG_FIRST_ATTEMPT\n```'
                        )
                    elif n == 2:
                        second_call_arrived.set()
                        time.sleep(10.0)
                        content = ""
                    else:
                        content = (
                            '```json\n{"thought":"resumed fix","plan":["write"],"action":"fs_write_workdir","target_file":"out.txt"}\n```\n'
                            '```python\nSIGKILL_RESUMED_OK\n```'
                        )
                    body = json.dumps({
                        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                        "usage": {"total_tokens": 30},
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = HTTPServer(("127.0.0.1", 0), _LocalLLMHandler)
            port = srv.server_address[1]
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                child_env = dict(os.environ)
                for k in ("GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "FREELLMAPI_ENABLED"):
                    child_env.pop(k, None)
                child_env["LOCAL_LLM_URL"] = f"http://127.0.0.1:{port}"
                child_env["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
                child_env["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
                child_env["RA_ONE_SUPERVISOR_SECRET"] = "d10-real-sigkill-secret-32b!"

                tests_dir = os.path.dirname(os.path.abspath(__file__))
                shim_prefix = (
                    f"import sys; sys.path.insert(0, {CORE_DIR!r}); sys.path.insert(0, {tests_dir!r}); "
                    "import test_phase4_hydra_loop, cli; "
                )
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        shim_prefix
                        + "raise SystemExit(cli.main(["
                        f"'run', 'Write out.txt with SIGKILL_RESUMED_OK', "
                        f"'--acceptance-file', {acc_file!r}, '--max-iter', '4', "
                        f"'--db-path', {db_path!r}, '--supervisor-dir', {sup_dir!r}, "
                        f"'--workdir', {tdir!r}, '--json']))",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=child_env,
                )
                self.assertTrue(second_call_arrived.wait(timeout=10.0), "Child never reached iteration 2 before SIGKILL")
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5.0)

                ckpt = CheckpointStore(db_path=db_path)
                runs = ckpt.list_runs(limit=5)
                self.assertEqual(len(runs), 1)
                run_id = runs[0]["run_id"]
                loaded = ckpt.load_checkpoint(run_id)
                self.assertIsNotNone(loaded)
                assert loaded is not None
                self.assertEqual(loaded["iteration_count"], 1)

                resumed_proc = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        shim_prefix
                        + "raise SystemExit(cli.main(["
                        f"'run', '--resume', {run_id!r}, "
                        f"'--db-path', {db_path!r}, '--supervisor-dir', {sup_dir!r}, "
                        f"'--workdir', {tdir!r}, '--json']))",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15.0,
                    env=child_env,
                )
                self.assertEqual(resumed_proc.returncode, 0, resumed_proc.stderr + resumed_proc.stdout)
                after = CheckpointStore(db_path=db_path).load_checkpoint(run_id)
                self.assertIsNotNone(after)
                assert after is not None
                self.assertEqual(after["outcome"], "done")
                self.assertEqual(after["iteration_count"], 2)
                with open(os.path.join(tdir, "out.txt"), "r", encoding="utf-8") as f:
                    self.assertEqual(f.read().strip(), "SIGKILL_RESUMED_OK")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_hydra_fault_injection_capability_routing_and_mid_task_model_switch(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        os.environ["DEEPSEEK_API_KEY"] = "ds-key"
        os.environ["FREELLMAPI_ENABLED"] = "true"
        os.environ["FREELLMAPI_BASE_URL"] = "https://relay.example.com"
        os.environ["FREELLMAPI_API_KEY"] = "free-key"

        router = HydraRouter()
        # Capability filtering excludes providers lacking json_mode (freellmapi has supports_json_mode=False)
        json_cands = [c.name for c in router.candidates(require_json_mode=True)]
        self.assertNotIn("freellmapi", json_cands)
        self.assertIn("gemini", json_cands)

        # Min context filter excludes smaller windows (groq 128k vs gemini 1M)
        large_ctx = [c.name for c in router.candidates(min_context_tokens=500000)]
        self.assertEqual(large_ctx, ["gemini"])

        # Fault injection sequence: Gemini 429 -> Groq timeout -> DeepSeek succeeds with cost estimate
        async def _gem_429(*_args, **_kwargs):
            err = RuntimeError("HTTP 429")
            setattr(err, "status_code", 429)
            raise err

        with patch.object(router, "_call_gemini", side_effect=_gem_429), patch.object(
            router,
            "_call_openai_compat",
            side_effect=[TimeoutError("simulated timeout"), ('{"ok": true}', 200, "deepseek-chat", 50)],
        ):
            res = asyncio.run(router.complete([{"role": "user", "content": "hi"}], role="actor"))
            self.assertEqual(res.provider, "deepseek")
            self.assertGreater(res.cost_usd_estimated, 0.0)

    def test_supervisor_kill_triggers_sentinel_signed_cmd_and_dead_man_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            sentinel = os.path.join(tdir, "KILL")
            secret = b"test-supervisor-secret-32-bytes!"
            watchdog = HardwareWatchdog(secret=secret)
            actuators = ActuatorController(watchdog=watchdog)
            actuators.write_gpio(17, 1)
            self.assertEqual(actuators.gpio_states[17], 1)

            # 1. Kill sentinel trigger kills looping child and cuts actuators
            cfg1 = SupervisorConfig(
                state_dir=os.path.join(tdir, "s1"),
                kill_sentinel_path=sentinel,
                lease_seconds=10.0,
                poll_interval_seconds=0.05,
                supervisor_secret=secret,
            )
            sup1 = Supervisor(config=cfg1, actuator_controller=actuators, watchdog=watchdog)
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write("STOP\n")
            res1 = sup1.supervise_command([sys.executable, "-c", "import time; time.sleep(10)"])
            self.assertTrue(res1["killed"])
            self.assertIn("kill_sentinel", res1["reason"])
            self.assertEqual(actuators.gpio_states[17], 0)
            self.assertTrue(actuators.cutoff_active)
            os.remove(sentinel)

            # 2. Signed kill command trigger (and forged signature rejection)
            s2_dir = os.path.join(tdir, "s2")
            os.makedirs(s2_dir, exist_ok=True)
            with open(os.path.join(s2_dir, "kill.cmd.json"), "w", encoding="utf-8") as f:
                json.dump({"command": "KILL", "reason": "forged", "ts": time.time(), "sig": "deadbeef"}, f)
            cfg2 = SupervisorConfig(
                state_dir=s2_dir,
                kill_sentinel_path=sentinel,
                lease_seconds=10.0,
                poll_interval_seconds=0.05,
                supervisor_secret=secret,
            )
            sup2 = Supervisor(config=cfg2)
            # Forged kill command must NOT trigger kill
            self.assertIsNone(sup2.check_triggers(time.time()))
            # Valid signed kill command MUST trigger kill
            write_signed_kill_command(state_dir=s2_dir, reason="operator_abort", secret=secret)
            res2 = sup2.supervise_command([sys.executable, "-c", "import time; time.sleep(10)"])
            self.assertTrue(res2["killed"])
            self.assertIn("signed_kill:operator_abort", res2["reason"])

            # 3. Dead-man lease expiry kills child that stops heartbeating
            s3_dir = os.path.join(tdir, "s3")
            cfg3 = SupervisorConfig(
                state_dir=s3_dir,
                kill_sentinel_path=sentinel,
                lease_seconds=0.15,
                poll_interval_seconds=0.05,
                supervisor_secret=secret,
            )
            sup3 = Supervisor(config=cfg3)
            res3 = sup3.supervise_command([sys.executable, "-c", "import time; time.sleep(10)"])
            self.assertTrue(res3["killed"])
            self.assertIn("dead_man_lease_expired", res3["reason"])

    def test_tier_b_mutation_candidate_promotion_and_auto_revert(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            # Create minimal project files in temp workspace
            with open(os.path.join(tdir, "schemas.py"), "w", encoding="utf-8") as f:
                f.write("VERSION = 1\n")
            with open(os.path.join(tdir, "security.py"), "w", encoding="utf-8") as f:
                f.write("# Tier C\n")

            mut = MutationEngine(base_dir=tdir)
            self.assertEqual(mut.classify_tier("tools/learned/x.py"), "A")
            self.assertEqual(mut.classify_tier("schemas.py"), "B")
            self.assertEqual(mut.classify_tier("security.py"), "C")

            # Live Tier-A mutate_code must still block Tier-B & Tier-C
            self.assertTrue(mut.is_locked_file("schemas.py")[0])
            self.assertFalse(mut.stage_tier_b_candidate("security.py", "# hacked")["ok"])

            rel_mgr = ReleaseManager(releases_root=os.path.join(tdir, ".raone_releases"))
            rel_mgr.register_baseline(tdir, release_name="v1_baseline")
            baseline_real = rel_mgr.current_release()

            # Stage valid Tier-B candidate without touching live tree
            cand_good = mut.stage_tier_b_candidate(
                "schemas.py",
                "VERSION = 2\nassert VERSION == 2\n",
                canary_code="assert 2 + 2 == 4\n",
            )
            self.assertTrue(cand_good["ok"], cand_good)
            with open(os.path.join(tdir, "schemas.py"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "VERSION = 1\n")

            # Supervisor promotes healthy candidate
            prom_ok = rel_mgr.promote_release(cand_good["candidate_dir"], lambda _cur: True)
            self.assertTrue(prom_ok["ok"])
            self.assertFalse(prom_ok["reverted"])
            good_real = rel_mgr.current_release()
            self.assertNotEqual(good_real, baseline_real)

            # Deliberately ship a broken Tier-B candidate -> post-flip health check fails -> auto-revert!
            cand_bad = mut.stage_tier_b_candidate("schemas.py", "VERSION = 999\n")
            self.assertTrue(cand_bad["ok"])
            prom_bad = rel_mgr.promote_release(cand_bad["candidate_dir"], lambda _cur: False)
            self.assertFalse(prom_bad["ok"])
            self.assertTrue(prom_bad["reverted"])
            self.assertEqual(rel_mgr.current_release(), good_real)

    def test_cli_run_status_kill_and_exit_codes(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["RA_ONE_SUPERVISOR_SECRET"] = "test-phase5-supervisor-secret-32b"
        with tempfile.TemporaryDirectory() as tdir:
            db_path = os.path.join(tdir, "cli.db")
            sup_dir = os.path.join(tdir, "sup")
            acc_file = os.path.join(tdir, "acc.json")
            with open(acc_file, "w", encoding="utf-8") as f:
                json.dump({"checks": [{"kind": "python_assert", "code": "assert add(2, 3) == 5"}], "require_executable_check": True}, f)

            # 1. Successful run -> exit code 0
            async def _fake_ok(*_args, **_kwargs):
                return (
                    '```json\n{"thought":"done","plan":["impl"],"action":"run_python"}\n```\n'
                    '```python\ndef add(a, b):\n    return a + b\nassert add(1, 1) == 2\n```',
                    50,
                    "gemini-2.5-flash",
                    10,
                )

            with patch("hydra_router.HydraRouter._call_gemini", side_effect=_fake_ok):
                rc0 = raone_cli.main([
                    "run", "implement add",
                    "--acceptance-file", acc_file,
                    "--budget", "2usd",
                    "--time", "5m",
                    "--db-path", db_path,
                    "--supervisor-dir", sup_dir,
                    "--workdir", tdir,
                    "--json",
                ])
            self.assertEqual(rc0, 0)

            # 2. Policy blocked run -> exit code 2
            async def _fake_blocked(*_args, **_kwargs):
                return (
                    '```json\n{"thought":"pin","plan":["gpio"],"action":"gpio_write","tool_args":{"pin":17,"value":1}}\n```',
                    20,
                    "gemini-2.5-flash",
                    10,
                )

            with patch("hydra_router.HydraRouter._call_gemini", side_effect=_fake_blocked):
                rc2 = raone_cli.main([
                    "run", "toggle gpio",
                    "--db-path", db_path,
                    "--supervisor-dir", sup_dir,
                    "--workdir", tdir,
                    "--json",
                ])
            self.assertEqual(rc2, 2)

            # 2b. Budget exhaustion -> exit code 3
            async def _fake_budget_loop(*_args, **_kwargs):
                return (
                    '```json\n{"thought":"loop","plan":["step"],"action":"run_python"}\n```\n```python\nx = 1\n```',
                    1000,
                    "gemini-2.5-flash",
                    10,
                )

            with patch("hydra_router.HydraRouter._call_gemini", side_effect=_fake_budget_loop):
                rc3 = raone_cli.main([
                    "run", "loop past budget",
                    "--acceptance-file", acc_file,
                    "--budget", "0.00001usd",
                    "--db-path", db_path,
                    "--supervisor-dir", sup_dir,
                    "--workdir", tdir,
                    "--json",
                ])
            self.assertEqual(rc3, 3)

            # 3. Signed kill command -> exit code 4
            raone_cli.main(["kill", "--reason", "cli_test_kill", "--supervisor-dir", sup_dir])
            rc4 = raone_cli.main([
                "run", "should be killed immediately",
                "--db-path", db_path,
                "--supervisor-dir", sup_dir,
                "--workdir", tdir,
                "--json",
            ])
            self.assertEqual(rc4, 4)

            # 4. Status command exits 0
            self.assertEqual(raone_cli.main(["status", "--db-path", db_path, "--supervisor-dir", sup_dir, "--json"]), 0)

    def test_quarantine_internet_learning_and_hardware_watchdog(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            ks = KnowledgeStore(store_path=os.path.join(tdir, "ks.json"))
            # Web-derived rule starts in quarantine
            q_rule = ks.record_rule(
                task_domain="web_intelligence",
                error_signature="web_fact",
                winning_strategy="Always validate headers from docs",
                source_urls=["https://docs.python.org/3/"],
            )
            self.assertEqual(q_rule["status"], "quarantined")
            self.assertEqual(ks.recall_rules("validate headers", include_quarantined=False), [])
            self.assertEqual(len(ks.list_quarantined()), 1)

            # Cannot promote without passing verification
            denied = ks.promote_rule(q_rule["id"], verifier_passed=False)
            self.assertFalse(denied["ok"])
            # Promoted ONLY after passing executable verification
            ok_prom = ks.promote_rule(q_rule["id"], verifier_passed=True, test_hash="abc123")
            self.assertTrue(ok_prom["ok"])
            self.assertEqual(len(ks.recall_rules("validate headers", include_quarantined=False)), 1)

            # PolicyEngine default-deny on GPIO / Serial + explicit allowlist
            pol = PolicyEngine()
            ctx_deny = PolicyContext(workdir=tdir, allow_hardware=False)
            self.assertFalse(pol.authorize("gpio_write", {"pin": 17, "value": 1}, ctx_deny).allowed)

            ctx_unconfirmed = PolicyContext(workdir=tdir, allow_hardware=True, allowed_pins=(17,))
            self.assertFalse(pol.authorize("gpio_write", {"pin": 17, "value": 1}, ctx_unconfirmed).allowed)

            ctx_ok = PolicyContext(workdir=tdir, allow_hardware=True, allowed_pins=(17,))
            ctx_ok.confirm_call("gpio_write", {"pin": 17, "value": 1})
            self.assertTrue(pol.authorize("gpio_write", {"pin": 17, "value": 1}, ctx_ok).allowed)
            self.assertFalse(pol.authorize("gpio_write", {"pin": 22, "value": 1}, ctx_ok).allowed)

            # Hardware ESP32 UART watchdog: valid heartbeat keeps relays energized; 3 misses trip relays
            secret = b"esp32-uart-secret-key-32-bytes!!"
            mcu = MockESP32Watchdog(secret=secret, max_missed=3)
            wd = HardwareWatchdog(transport=mcu, secret=secret, max_missed=3)
            self.assertTrue(wd.pulse())
            self.assertTrue(mcu.relays_energized)
            wd.record_missed_tick()
            wd.record_missed_tick()
            self.assertTrue(mcu.relays_energized)
            wd.record_missed_tick()
            self.assertFalse(mcu.relays_energized)
            self.assertEqual(mcu.trip_reason, "missed_3_heartbeats")


if __name__ == "__main__":
    unittest.main()
