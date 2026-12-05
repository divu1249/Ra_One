import asyncio
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

# Reuse pure-stdlib shims when optional packages aren't installed
import test_phase4_hydra_loop  # noqa: F401,E402

import cli as raone_cli  # noqa: E402
import sandbox  # noqa: E402
import sandbox_runner  # noqa: E402
from hydra_router import (  # noqa: E402
    BillingExhaustedError,
    EmptyCompletionError,
    HydraRouter,
    OfflineTaskQueue,
    ProviderAuthError,
    RequestLevelError,
    TruncatedOutputError,
)
from mutation_engine import MutationEngine  # noqa: E402
from security import generate_runner_secret, validate_startup_config  # noqa: E402


class Stage0RemediationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for key in (
            "RA_ONE_API_TOKEN",
            "RA_ONE_APPROVAL_SECRET",
            "RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET",
            "ALLOW_LIVE_MUTATIONS",
            "RA_ONE_SANDBOX_BACKEND",
            "RA_ONE_ALLOW_INSECURE_SUBPROCESS",
            "RA_ONE_SANDBOX_URL",
            "RA_ONE_SANDBOX_SECRET",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "API_KEY",
            "RA_ONE_ALLOW_GENERIC_API_KEY",
            "GROQ_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
            "LOCAL_LLM_URL",
            "FREELLMAPI_ENABLED",
            "HYDRA_DAILY_CAP",
            "HYDRA_DAILY_CAP_GEMINI",
            "HYDRA_DAILY_CAP_GROQ",
            "HYDRA_SEMAPHORE_WAIT_SECONDS",
        ):
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_runner_secret_fail_closed_startup_validation_and_independent_generation(self) -> None:
        self.assertFalse(sandbox_runner._verify_runner_token("", ""))
        self.assertFalse(sandbox_runner._verify_runner_token("anything", ""))
        self.assertFalse(sandbox_runner._verify_runner_token("", "secret"))
        self.assertTrue(sandbox_runner._verify_runner_token("secret-abc", "secret-abc"))

        with self.assertRaises(RuntimeError):
            sandbox_runner.validate_runner_startup({"RA_ONE_SANDBOX_SECRET": ""})

        with self.assertRaises(RuntimeError):
            sandbox_runner.validate_runner_startup(
                {"RA_ONE_API_TOKEN": "same-secret", "RA_ONE_SANDBOX_SECRET": "same-secret"}
            )

        gen = generate_runner_secret()
        gen2 = sandbox_runner.generate_runner_secret()
        self.assertGreaterEqual(len(gen), 32)
        self.assertNotEqual(gen, gen2)
        self.assertEqual(
            sandbox_runner.validate_runner_startup({"RA_ONE_API_TOKEN": "api-tok", "RA_ONE_SANDBOX_SECRET": gen}),
            gen,
        )

        # validate_startup_config flags missing secrets cleanly without exposing secret values
        issues = validate_startup_config(
            {
                "RA_ONE_API_TOKEN": "",
                "RA_ONE_SANDBOX_BACKEND": "remote",
                "RA_ONE_SANDBOX_URL": "",
                "RA_ONE_SANDBOX_SECRET": "",
                "ALLOW_LIVE_MUTATIONS": "true",
                "RA_ONE_APPROVAL_SECRET": "",
            }
        )
        self.assertEqual(len(issues), 4)
        self.assertTrue(any("RA_ONE_API_TOKEN" in i for i in issues))
        self.assertTrue(any("RA_ONE_SANDBOX_SECRET" in i for i in issues))
        self.assertTrue(any("RA_ONE_APPROVAL_SECRET" in i for i in issues))

    def test_runner_concurrency_cap_and_payload_validation(self) -> None:
        # Payload validation guards
        ok, st, _, _ = sandbox_runner._validate_execute_payload(["not-an-object"])
        self.assertFalse(ok)
        self.assertEqual(st, 400)

        ok_big, st_big, _, _ = sandbox_runner._validate_execute_payload({"code": "x" * (sandbox_runner.MAX_CODE_BYTES + 1)})
        self.assertFalse(ok_big)
        self.assertEqual(st_big, 413)

        ok_bad_tool, st_bad_tool, _, _ = sandbox_runner._validate_execute_payload(
            {"code": "print(1)", "learned_tools": {"../evil.py": "x=1"}}
        )
        self.assertFalse(ok_bad_tool)
        self.assertEqual(st_bad_tool, 400)

        # Live server test with max_concurrent=1: second concurrent call gets 429; active_executions returns to 0
        async def _run() -> None:
            os.environ["RA_ONE_SANDBOX_SECRET"] = "runner-test-secret-0123456789"
            limiter = sandbox_runner.RunnerExecutionLimiter(max_concurrent=1)

            async def _conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                await sandbox_runner.handle_connection(reader, writer, limiter=limiter)

            server = await asyncio.start_server(_conn, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                def _post(body_dict: dict) -> tuple[int, dict]:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/execute",
                        data=json.dumps(body_dict).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "X-Sandbox-Token": "runner-test-secret-0123456789",
                        },
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:  # noqa: S310
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as exc:
                        return exc.code, json.loads(exc.read().decode("utf-8"))

                # Slow call occupies slot #1 while fast call #2 gets 429
                t1 = asyncio.create_task(asyncio.to_thread(_post, {"code": "import time; time.sleep(0.35); print('ok')"}))
                await asyncio.sleep(0.08)
                st2, payload2 = await asyncio.to_thread(_post, {"code": "print('blocked')"})
                st1, payload1 = await t1

                self.assertEqual(st1, 200)
                self.assertTrue(payload1["success"])
                self.assertTrue(str(payload1.get("execution_id", "")).startswith("sbx_"))
                self.assertEqual(st2, 429)
                self.assertIn("concurrency limit", payload2["error"])
                self.assertEqual(len(limiter.active), 0)

                # /health reports auth_configured and active_executions == 0
                def _get_health() -> dict:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3.0) as h_resp:  # noqa: S310
                        return json.loads(h_resp.read().decode("utf-8"))

                h_data = await asyncio.to_thread(_get_health)
                self.assertTrue(h_data["auth_configured"])
                self.assertEqual(h_data["active_executions"], 0)
                self.assertEqual(h_data["max_concurrent"], 1)
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run())

    def test_sandbox_no_silent_subprocess_fallback_and_minimal_remote_tools(self) -> None:
        # Default backend is remote and never silently downgrades to subprocess
        default_be = sandbox.select_sandbox_backend()
        self.assertIsInstance(default_be, sandbox.RemoteSandboxBackend)
        res_no_url = asyncio.run(default_be.execute_python("print(1)", timeout_seconds=5))
        self.assertFalse(res_no_url.success)

        # RemoteSandboxBackend with URL but empty secret MUST fail closed
        be_no_secret = sandbox.RemoteSandboxBackend(endpoint_url="http://127.0.0.1:9999/execute", shared_secret="")
        res_no_sec = asyncio.run(be_no_secret.execute_python("print(1)", timeout_seconds=5))
        self.assertFalse(res_no_sec.success)
        self.assertIn("RA_ONE_SANDBOX_SECRET", res_no_sec.traceback_text)

        # "auto" without bwrap/docker/remote refuses silent downgrade unless RA_ONE_ALLOW_INSECURE_SUBPROCESS=true
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "auto"
        with patch("sandbox.shutil.which", return_value=None), patch("sandbox.os.path.exists", return_value=False):
            blocked_auto = sandbox.select_sandbox_backend()
            self.assertIsInstance(blocked_auto, sandbox.UnconfiguredSandboxBackend)
            diag = sandbox.get_sandbox_diagnostics()
            self.assertFalse(diag["ready"])
            self.assertFalse(diag["isolated"])

            os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
            explicit_sub = sandbox.select_sandbox_backend()
            self.assertIsInstance(explicit_sub, sandbox.SubprocessSandboxBackend)

        # "subprocess" mode requires explicit RA_ONE_ALLOW_INSECURE_SUBPROCESS=true
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "false"
        self.assertIsInstance(sandbox.select_sandbox_backend(), sandbox.UnconfiguredSandboxBackend)

        # BubblewrapSandboxBackend fails closed when bwrap binary is absent
        with patch("sandbox.shutil.which", return_value=None):
            res_no_bw = asyncio.run(sandbox.BubblewrapSandboxBackend().execute_python("print(1)", timeout_seconds=5))
            self.assertFalse(res_no_bw.success)
            self.assertIn("BubblewrapSandboxError", res_no_bw.traceback_text)

        # Remote payload includes ONLY explicitly imported authorized learned tool(s)
        with tempfile.TemporaryDirectory() as tdir:
            with open(os.path.join(tdir, "used_tool.py"), "w", encoding="utf-8") as f:
                f.write("def hi(): return 'ok'\n")
            with open(os.path.join(tdir, "unused_tool.py"), "w", encoding="utf-8") as f:
                f.write("SECRET_STUFF = 'dont-send-me'\n")
            with open(os.path.join(tdir, "unregistered_tool.py"), "w", encoding="utf-8") as f:
                f.write("ROGUE = True\n")
            with open(os.path.join(tdir, "registry.json"), "w", encoding="utf-8") as f:
                json.dump([{"name": "used_tool"}, {"name": "unused_tool"}], f)

            captured_payload: dict[str, object] = {}

            class _FakeResp:
                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

                def read(self) -> bytes:
                    return json.dumps({"success": True, "stdout": "ok", "stderr": "", "exit_code": 0, "traceback_text": ""}).encode("utf-8")

            def _fake_urlopen(req, timeout=None):
                captured_payload["body"] = json.loads(req.data.decode("utf-8"))
                return _FakeResp()

            be = sandbox.RemoteSandboxBackend(endpoint_url="http://127.0.0.1:8090/execute", shared_secret="sec")
            with patch("sandbox.urllib.request.urlopen", side_effect=_fake_urlopen):
                res = asyncio.run(
                    be.execute_python(
                        "from tools.learned.used_tool import hi\nprint(hi())\n",
                        timeout_seconds=5,
                        learned_tools_dir=tdir,
                    )
                )
            self.assertTrue(res.success)
            tools_sent = captured_payload["body"]["learned_tools"]  # type: ignore[index]
            self.assertEqual(list(tools_sent.keys()), ["used_tool.py"])

    def test_docker_sandbox_timeout_triggers_explicit_container_cleanup(self) -> None:
        cmds: list[list[str]] = []

        class _HungProc:
            def __init__(self) -> None:
                self.pid = 99999
                self.returncode = None
                self.stdout = None
                self.stderr = None

            def kill(self) -> None:
                self.returncode = -9

            async def wait(self) -> int:
                return 0

        class _RmProc:
            def __init__(self) -> None:
                self.returncode = 0

            async def wait(self) -> int:
                return 0

        async def _fake_exec(*cmd, **_kwargs):
            cmds.append(list(cmd))
            if cmd[:2] == ("docker", "run"):
                return _HungProc()
            return _RmProc()

        backend = sandbox.DockerSandboxBackend(image="python:3.11-slim")
        with patch("sandbox.shutil.which", return_value="/usr/bin/docker"), patch(
            "sandbox.asyncio.create_subprocess_exec", side_effect=_fake_exec
        ), patch("sandbox._run_bounded_subprocess", return_value=("", "", 124, True)):
            res = asyncio.run(backend.execute_python("import time; time.sleep(99)", timeout_seconds=1))

        self.assertFalse(res.success)
        self.assertEqual(res.exit_code, 124)
        self.assertGreaterEqual(len(cmds), 2)
        run_cmd, rm_cmd = cmds[0], cmds[1]
        self.assertIn("--name", run_cmd)
        container_name = run_cmd[run_cmd.index("--name") + 1]
        self.assertTrue(container_name.startswith("raone_sb_"))
        self.assertEqual(rm_cmd, ["docker", "rm", "-f", container_name])

    def test_hydra_semaphore_wait_does_not_penalize_provider_health(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        os.environ["HYDRA_SEMAPHORE_WAIT_SECONDS"] = "0.1"

        router = HydraRouter()

        async def _run() -> None:
            # Pre-saturate Gemini's semaphore slots
            for _ in range(router.provider_max_concurrency):
                await router._semaphores["gemini"].acquire()

            with patch.object(router, "_call_openai_compat", return_value=('{"ok":true}', 15, "llama-3.3-70b-versatile", 5)):
                res = await router.complete([{"role": "user", "content": "hi"}], role="actor")
                self.assertEqual(res.provider, "groq")

        asyncio.run(_run())
        self.assertEqual(router.states["gemini"].fail_streak, 0)
        self.assertEqual(router.states["gemini"].cooldown_until, 0.0)

    def test_hydra_failure_categories_and_request_error_never_queued(self) -> None:
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
        os.environ["RA_ONE_SUPERVISOR_SECRET"] = "stage0-sup-secret-32b!"
        router = HydraRouter()

        self.assertEqual(router.classify_failure(TruncatedOutputError("cut")), "truncated_response")
        self.assertEqual(router.classify_failure(EmptyCompletionError("nil")), "empty_response")
        self.assertEqual(router.classify_failure(RequestLevelError("400")), "request_validation")
        self.assertEqual(router.classify_failure(ProviderAuthError("401")), "authentication")
        self.assertEqual(router.classify_failure(BillingExhaustedError("402")), "billing_exhausted")
        self.assertEqual(router.classify_failure(RuntimeError("rate limited"), status_code=429), "rate_limit")
        self.assertEqual(router.classify_failure(RuntimeError("socket reset"), status_code=503), "transient")

        # When all configured providers raise RequestLevelError, HydraRouter raises RequestLevelError (not HYDRA_EXHAUSTED)
        async def _bad_req(*_args, **_kwargs):
            raise RequestLevelError("HTTP 400: invalid message length")

        with patch.object(router, "_call_gemini", side_effect=_bad_req):
            with self.assertRaises(RequestLevelError):
                asyncio.run(router.complete([{"role": "user", "content": "bad"}], role="actor"))
        self.assertNotEqual(router.active_tier, "TIER_3")

        # Verify CLI also does NOT enqueue RequestLevelError into OfflineTaskQueue
        with tempfile.TemporaryDirectory() as tdir:
            router.queue = OfflineTaskQueue(db_path=os.path.join(tdir, "queue.db"))
            with patch.object(router, "_call_gemini", side_effect=_bad_req):
                summary = asyncio.run(
                    raone_cli.execute_task_once(
                        task="bad request task",
                        db_path=os.path.join(tdir, "ckpt.db"),
                        supervisor_dir=os.path.join(tdir, "sup"),
                        workdir=tdir,
                        jsonl=True,
                        router=router,
                    )
                )
            self.assertEqual(summary["outcome"], "blocked")
            self.assertIn("RequestLevelError", summary["halt_reason"])
            self.assertEqual(router.queue.pending_count(), 0)

    def test_provider_daily_caps_generic_api_key_opt_in_and_persistent_approval_secret(self) -> None:
        # Generic API_KEY is ignored unless RA_ONE_ALLOW_GENERIC_API_KEY=true
        os.environ["API_KEY"] = "generic-shared-key"
        router = HydraRouter()
        self.assertNotIn("gemini", [c.name for c in router.candidates(role="actor")])

        os.environ["RA_ONE_ALLOW_GENERIC_API_KEY"] = "true"
        self.assertIn("gemini", [c.name for c in router.candidates(role="actor")])

        # Provider-specific daily cap suppresses exhausted provider without affecting other providers
        os.environ.pop("API_KEY", None)
        os.environ["GEMINI_API_KEY"] = "gem-key"
        os.environ["GROQ_API_KEY"] = "groq-key"
        os.environ["HYDRA_DAILY_CAP_GEMINI"] = "2"
        os.environ["HYDRA_DAILY_CAP_GROQ"] = "10"

        router._record_success("gemini", "TIER_0", 20.0, 50)
        router._record_success("gemini", "TIER_0", 20.0, 49)
        cands = [c.name for c in router.candidates(role="actor")]
        self.assertNotIn("gemini", cands)
        self.assertIn("groq", cands)
        gem_status = next(s for s in router.get_provider_statuses() if s.name == "gemini")
        self.assertEqual(gem_status.daily_requests, 2)
        self.assertEqual(gem_status.daily_cap, 2)
        self.assertFalse(gem_status.healthy)

        # MutationEngine refuses ephemeral secret when ALLOW_LIVE_MUTATIONS=true or RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET=true
        with tempfile.TemporaryDirectory() as tdir:
            os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
            os.environ.pop("RA_ONE_APPROVAL_SECRET", None)
            with self.assertRaises(RuntimeError):
                MutationEngine(base_dir=tdir)

            os.environ["ALLOW_LIVE_MUTATIONS"] = "false"
            os.environ["RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET"] = "true"
            with self.assertRaises(RuntimeError):
                MutationEngine(base_dir=tdir)

            os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
            os.environ["RA_ONE_APPROVAL_SECRET"] = "persistent-hmac-key"
            ok_eng = MutationEngine(base_dir=tdir)
            self.assertFalse(ok_eng._ephemeral_secret)


if __name__ == "__main__":
    unittest.main()
