import asyncio
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

import sandbox  # noqa: E402
from web_engine import (  # noqa: E402
    WebIntelligenceEngine,
    build_pinned_request_target,
    validate_public_url,
    validate_public_url_async,
)


class Phase3SandboxAndWebTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_sandbox_scrubs_secrets_and_removed_simulate_mutation(self) -> None:
        self.assertFalse(hasattr(sandbox, "simulate_mutation"))

        os.environ["GEMINI_API_KEY"] = "secret-gemini-value"
        os.environ["RA_ONE_API_TOKEN"] = "secret-api-token"
        os.environ["GROQ_API_KEY"] = "secret-groq-value"

        code = (
            "import os\n"
            "for k in ('GEMINI_API_KEY', 'RA_ONE_API_TOKEN', 'GROQ_API_KEY'):\n"
            "    assert k not in os.environ, f'Leaked {k}'\n"
            "print('ENV_CLEAN')\n"
        )
        res = asyncio.run(sandbox.run_python_sandbox_async(code, timeout_seconds=5, learned_tools_dir=""))
        self.assertTrue(res.success, res.traceback_text)
        self.assertIn("ENV_CLEAN", res.stdout)

    def test_sandbox_is_nonblocking_imports_learned_tools_kills_timeout_and_truncates(self) -> None:
        async def _check_nonblocking() -> None:
            ticks = 0

            async def ticker() -> None:
                nonlocal ticks
                for _ in range(5):
                    await asyncio.sleep(0.04)
                    ticks += 1

            sb_task = asyncio.create_task(
                sandbox.run_python_sandbox_async("import time; time.sleep(0.25); print('done')", timeout_seconds=5, learned_tools_dir="")
            )
            tick_task = asyncio.create_task(ticker())
            res, _ = await asyncio.gather(sb_task, tick_task)
            self.assertTrue(res.success, res.traceback_text)
            self.assertGreaterEqual(ticks, 3, "Event loop was blocked during sandbox execution!")

        asyncio.run(_check_nonblocking())

        # Learned tools import under python -I
        with tempfile.TemporaryDirectory() as tdir:
            with open(os.path.join(tdir, "helper_calc.py"), "w", encoding="utf-8") as f:
                f.write("def mul(a, b):\n    return a * b\n")
            res_import = asyncio.run(
                sandbox.run_python_sandbox_async(
                    "from tools.learned.helper_calc import mul\nassert mul(6, 7) == 42\nprint('IMPORT_OK')\n",
                    timeout_seconds=5,
                    learned_tools_dir=tdir,
                )
            )
            self.assertTrue(res_import.success, res_import.traceback_text)
            self.assertIn("IMPORT_OK", res_import.stdout)

        # Timeout kill
        res_to = asyncio.run(
            sandbox.run_python_sandbox_async("import time\ntime.sleep(5)\n", timeout_seconds=1, learned_tools_dir="")
        )
        self.assertFalse(res_to.success)
        self.assertEqual(res_to.exit_code, 124)

        # Output truncation
        res_trunc = asyncio.run(
            sandbox.run_python_sandbox_async("print('A' * 40000)\n", timeout_seconds=5, learned_tools_dir="")
        )
        self.assertTrue(res_trunc.success)
        self.assertIn("[truncated", res_trunc.stdout)

    def test_docker_sandbox_backend_builds_hardened_flags(self) -> None:
        captured: dict[str, object] = {}

        class _FakeProc:
            def __init__(self) -> None:
                self.returncode = 0
                self.stdout = None
                self.stderr = None

            async def wait(self):
                return 0

        async def _fake_exec(*cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["env"] = kwargs.get("env")
            return _FakeProc()

        backend = sandbox.DockerSandboxBackend(image="python:3.11-slim")
        with patch("asyncio.create_subprocess_exec", side_effect=_fake_exec):
            res = asyncio.run(backend.execute_python("print('DOCKER_OK')", timeout_seconds=5))

        self.assertTrue(res.success)
        cmd = captured["cmd"]
        assert isinstance(cmd, list)
        self.assertIn("--network", cmd)
        self.assertEqual(cmd[cmd.index("--network") + 1], "none")
        self.assertIn("--read-only", cmd)
        self.assertIn("--cap-drop", cmd)
        self.assertEqual(cmd[cmd.index("--cap-drop") + 1], "ALL")
        self.assertIn("--security-opt", cmd)
        self.assertEqual(cmd[cmd.index("--security-opt") + 1], "no-new-privileges")
        self.assertIn("--user", cmd)
        self.assertEqual(cmd[cmd.index("--user") + 1], "65534:65534")

    def test_ssrf_blocks_obfuscated_ips_cgnat_nat64_and_mixed_dns(self) -> None:
        blocked_urls = [
            "http://localhost/admin",
            "http://localhost./admin",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://127.0.0.1:8000/health",
            "http://127.1/secret",
            "http://2130706433/secret",
            "http://0x7f000001/secret",
            "http://0177.0.0.1/secret",
            "http://[::1]/secret",
            "http://[::ffff:127.0.0.1]/secret",
            "http://100.64.0.1/internal",
            "http://[64:ff9b::127.0.0.1]/internal",
            "http://[64:ff9b:1::10.0.0.1]/internal",
            "http://user:pass@93.184.216.34/",
            "file:///etc/passwd",
        ]
        for u in blocked_urls:
            ok, reason = validate_public_url(u, resolve_dns=False)
            self.assertFalse(ok, f"Expected SSRF guard to block '{u}', but allowed!")
            self.assertTrue(reason)

        # Public literal IP allowed
        ok_pub, _ = validate_public_url("https://93.184.216.34/docs", resolve_dns=False)
        self.assertTrue(ok_pub)

        # Async DNS pinning & mixed-record rejection
        class _FakeLoop:
            def __init__(self, ips):
                self._ips = ips

            async def getaddrinfo(self, _host, _port, type=None):
                return [(2, 1, 6, "", (ip, 443)) for ip in self._ips]

        with patch("asyncio.get_running_loop", return_value=_FakeLoop(["93.184.216.34"])):
            ok_dns, _, pinned = asyncio.run(validate_public_url_async("https://example.com/docs", resolve_dns=True))
            self.assertTrue(ok_dns)
            self.assertEqual(pinned, ["93.184.216.34"])

        with patch("asyncio.get_running_loop", return_value=_FakeLoop(["93.184.216.34", "10.0.0.5"])):
            ok_mixed, reason_mixed, _ = asyncio.run(validate_public_url_async("https://rebind.example.com/", resolve_dns=True))
            self.assertFalse(ok_mixed)
            self.assertIn("10.0.0.5", reason_mixed)

        pinned_url, headers, extensions = build_pinned_request_target("https://example.com:8443/path?a=1", "93.184.216.34")
        self.assertEqual(pinned_url, "https://93.184.216.34:8443/path?a=1")
        self.assertEqual(headers["Host"], "example.com:8443")
        self.assertEqual(extensions.get("sni_hostname"), "example.com")

    def test_jina_tier2_fallback_is_opt_in_only(self) -> None:
        engine = WebIntelligenceEngine(allowed_domains={"example.com"})
        fetched_urls: list[str] = []

        async def _fake_fetch(url: str):
            fetched_urls.append(url)
            if url.startswith("https://r.jina.ai/"):
                return 200, "text/markdown", "# Rendered Docs\n" + ("markdown content " * 10)
            return 403, "text/html", "<html>Forbidden</html>"

        with patch("web_engine.validate_public_url_async", return_value=(True, "", ["93.184.216.34"])), patch.object(
            engine, "_fetch_limited_bytes", side_effect=_fake_fetch
        ):
            os.environ["ALLOW_JINA_SCRAPER"] = "false"
            res_off = asyncio.run(engine.scrape_url("https://example.com/protected"))
            self.assertFalse(res_off.ok)
            self.assertFalse(any("r.jina.ai" in u for u in fetched_urls))

            fetched_urls.clear()
            os.environ["ALLOW_JINA_SCRAPER"] = "true"
            res_on = asyncio.run(engine.scrape_url("https://example.com/protected"))
            self.assertTrue(res_on.ok)
            self.assertEqual(res_on.tier_used, "tier2_jina")
            self.assertTrue(any("r.jina.ai" in u for u in fetched_urls))

    def test_remote_sandbox_runner_and_bubblewrap_backend_and_robots_policy(self) -> None:
        import sandbox_runner

        async def _run_remote_test() -> None:
            os.environ["RA_ONE_SANDBOX_SECRET"] = "runner-secret-xyz"
            server = await asyncio.start_server(sandbox_runner.handle_connection, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                with tempfile.TemporaryDirectory() as tdir:
                    with open(os.path.join(tdir, "tool_mod.py"), "w", encoding="utf-8") as f:
                        f.write("def triple(x):\n    return x * 3\n")
                    bad_backend = sandbox.RemoteSandboxBackend(
                        endpoint_url=f"http://127.0.0.1:{port}/execute",
                        shared_secret="wrong-secret",
                    )
                    denied = await bad_backend.execute_python("print(1)", timeout_seconds=5, learned_tools_dir=tdir)
                    self.assertFalse(denied.success)
                    self.assertIn("401", denied.traceback_text)

                    ok_backend = sandbox.RemoteSandboxBackend(
                        endpoint_url=f"http://127.0.0.1:{port}/execute",
                        shared_secret="runner-secret-xyz",
                    )
                    res = await ok_backend.execute_python(
                        "from tools.learned.tool_mod import triple\nassert triple(4) == 12\nprint('REMOTE_OK')\n",
                        timeout_seconds=5,
                        learned_tools_dir=tdir,
                    )
                    self.assertTrue(res.success, res.traceback_text)
                    self.assertIn("REMOTE_OK", res.stdout)
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run_remote_test())

        # Bubblewrap flags check
        captured: dict[str, object] = {}

        class _FakeProc:
            def __init__(self) -> None:
                self.returncode = 0
                self.stdout = None
                self.stderr = None

            async def wait(self):
                return 0

        async def _fake_exec(*cmd, **_kwargs):
            captured["cmd"] = list(cmd)
            return _FakeProc()

        bw = sandbox.BubblewrapSandboxBackend()
        with patch("sandbox.shutil.which", return_value="/usr/bin/bwrap"), patch(
            "asyncio.create_subprocess_exec", side_effect=_fake_exec
        ):
            res_bw = asyncio.run(bw.execute_python("print('bw')", timeout_seconds=5))
        self.assertTrue(res_bw.success, res_bw.traceback_text)
        self.assertIn("--unshare-all", captured["cmd"])
        self.assertIn("--clearenv", captured["cmd"])

        # Robots.txt disallow blocks scrape
        from urllib.robotparser import RobotFileParser

        rp = RobotFileParser()
        rp.parse(["User-agent: *", "Disallow: /private/"])
        engine = WebIntelligenceEngine()
        engine._robots_cache["https://example.com"] = (1e12, rp)
        with patch("web_engine.validate_public_url_async", return_value=(True, "", ["93.184.216.34"])):
            allowed = asyncio.run(engine._check_robots_allowed("https://example.com/private/secret.html"))
            self.assertFalse(allowed)


if __name__ == "__main__":
    unittest.main()
