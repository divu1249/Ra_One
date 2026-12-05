import ctypes
import ctypes.util
import importlib.util
import os
import sys
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from security import (  # noqa: E402
    ConcurrencyLimiter,
    InMemoryRateLimiter,
    disable_process_dumpable,
    minimal_health_payload,
    parse_allowed_origins,
    resolve_bind_host,
    resolve_bind_port,
    resolve_client_ip,
    verify_bearer_token,
)


class Phase1SecurityTests(unittest.TestCase):
    def test_verify_bearer_token_fails_closed_when_unset_or_empty(self) -> None:
        self.assertFalse(verify_bearer_token("Bearer any-token", ""))
        self.assertFalse(verify_bearer_token("Bearer any-token", None))
        self.assertFalse(verify_bearer_token("Bearer ", "expected-secret-token"))
        self.assertFalse(verify_bearer_token("", "expected-secret-token"))
        self.assertFalse(verify_bearer_token(None, "expected-secret-token"))
        self.assertFalse(verify_bearer_token("Basic dXNlcjpwYXNz", "expected-secret-token"))
        self.assertFalse(verify_bearer_token("Bearer wrong-token", "expected-secret-token"))
        self.assertTrue(verify_bearer_token("Bearer expected-secret-token", "expected-secret-token"))
        self.assertTrue(verify_bearer_token("bearer expected-secret-token", "expected-secret-token"))

    def test_parse_allowed_origins_rejects_wildcard_and_invalid_schemes(self) -> None:
        self.assertEqual(parse_allowed_origins(None), [])
        self.assertEqual(parse_allowed_origins("*"), [])
        self.assertEqual(
            parse_allowed_origins("*, http://localhost:3000/, https://hud.example.com, ftp://bad.local, http://localhost:3000"),
            ["http://localhost:3000", "https://hud.example.com"],
        )

    def test_resolve_bind_host_defaults_to_loopback(self) -> None:
        self.assertEqual(resolve_bind_host({}), "127.0.0.1")
        self.assertEqual(resolve_bind_host({"HOST": "0.0.0.0"}), "0.0.0.0")
        self.assertEqual(resolve_bind_host({"RA_ONE_BIND_HOST": "127.0.0.1", "HOST": "0.0.0.0"}), "127.0.0.1")
        self.assertEqual(resolve_bind_port({}), 8000)
        self.assertEqual(resolve_bind_port({"RA_ONE_CORE_PORT": "9100"}), 9100)

    def test_resolve_client_ip_ignores_xff_unless_trust_proxy_enabled(self) -> None:
        self.assertEqual(resolve_client_ip("10.0.0.5", "203.0.113.9, 198.51.100.1", trust_proxy=False), "10.0.0.5")
        self.assertEqual(resolve_client_ip("10.0.0.5", "198.51.100.99, 203.0.113.9", trust_proxy=True), "203.0.113.9")

    def test_rate_limiter_enforces_limit_and_recovers_after_window(self) -> None:
        limiter = InMemoryRateLimiter(max_requests=2, window_seconds=10.0)
        ok1, _ = limiter.check("127.0.0.1", now=100.0)
        ok2, _ = limiter.check("127.0.0.1", now=101.0)
        ok3, retry_after = limiter.check("127.0.0.1", now=102.0)
        self.assertTrue(ok1)
        self.assertTrue(ok2)
        self.assertFalse(ok3)
        self.assertGreaterEqual(retry_after, 1)

        # Different IP still allowed
        other_ok, _ = limiter.check("127.0.0.2", now=102.0)
        self.assertTrue(other_ok)

        # After window elapses, original IP allowed again
        recovered, _ = limiter.check("127.0.0.1", now=111.0)
        self.assertTrue(recovered)

    def test_concurrency_limiter_caps_slots_and_handles_release(self) -> None:
        cap = ConcurrencyLimiter(max_concurrent=2)
        self.assertTrue(cap.try_acquire())
        self.assertTrue(cap.try_acquire())
        self.assertFalse(cap.try_acquire())
        self.assertEqual(cap.active_count, 2)
        cap.release()
        self.assertEqual(cap.active_count, 1)
        self.assertTrue(cap.try_acquire())
        cap.release()
        cap.release()
        cap.release()
        self.assertEqual(cap.active_count, 0)

    def test_minimal_health_payload_omits_sensitive_internals(self) -> None:
        payload = minimal_health_payload("online")
        self.assertEqual(set(payload.keys()), {"status", "core", "auth_required"})
        self.assertTrue(payload["auth_required"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "PR_SET_DUMPABLE is Linux-specific")
    def test_disable_process_dumpable_sets_non_dumpable_on_linux(self) -> None:
        self.assertTrue(disable_process_dumpable())
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        libc = ctypes.CDLL(libc_name, use_errno=True)
        # PR_GET_DUMPABLE == 3
        self.assertEqual(int(libc.prctl(3, 0, 0, 0, 0)), 0)

    def test_resolve_supervisor_status_fails_closed_without_supervisor_secret(self) -> None:
        from supervisor import SupervisorIPCClient, resolve_supervisor_status

        saved_sec = os.environ.pop("RA_ONE_SUPERVISOR_SECRET", None)
        saved_app = os.environ.pop("RA_ONE_APPROVAL_SECRET", None)
        try:
            code_unset, payload_unset = resolve_supervisor_status(SupervisorIPCClient(socket_path=""))
            self.assertEqual(code_unset, 503)
            self.assertFalse(payload_unset["reachable"])
            self.assertEqual(payload_unset["status"], "supervisor unreachable")

            code_missing, payload_missing = resolve_supervisor_status(
                SupervisorIPCClient(socket_path="/tmp/raone_nonexistent_supervisor.sock")
            )
            self.assertEqual(code_missing, 503)
            self.assertFalse(payload_missing["reachable"])
            self.assertEqual(payload_missing["status"], "supervisor unreachable")
        finally:
            if saved_sec is not None:
                os.environ["RA_ONE_SUPERVISOR_SECRET"] = saved_sec
            if saved_app is not None:
                os.environ["RA_ONE_APPROVAL_SECRET"] = saved_app

    @unittest.skipUnless(importlib.util.find_spec("fastapi") is not None, "FastAPI not installed in current container")
    def test_fastapi_routes_enforce_auth_and_live_mutation_gate(self) -> None:
        from fastapi.testclient import TestClient
        import main as core_main

        os.environ.pop("RA_ONE_SUPERVISOR_SECRET", None)
        os.environ.pop("RA_ONE_APPROVAL_SECRET", None)
        os.environ.pop("RA_ONE_SUPERVISOR_SOCKET", None)
        os.environ["RA_ONE_API_TOKEN"] = "test-phase1-token"
        os.environ["ALLOW_LIVE_MUTATIONS"] = "false"
        app = core_main.create_app()
        client = TestClient(app)

        # Unauthenticated /health is minimal
        h_unauth = client.get("/health")
        self.assertEqual(h_unauth.status_code, 200)
        self.assertNotIn("providers", h_unauth.json())

        # Unauthenticated protected routes return 401
        for method, path in [
            ("GET", "/memory"),
            ("GET", "/knowledge"),
            ("GET", "/tools/learned"),
            ("GET", "/mutations"),
            ("POST", "/mutations/rollback"),
            ("POST", "/mutations/mut_1/apply"),
            ("POST", "/mutations/mut_1/rollback"),
            ("GET", "/queue"),
            ("POST", "/queue/flush"),
            ("GET", "/supervisor/status"),
            ("POST", "/chat"),
        ]:
            resp = client.request(method, path, json={"message": "hi"} if path == "/chat" else None)
            self.assertEqual(resp.status_code, 401, f"Expected 401 for {method} {path}")

        # Authenticated /health includes full details and /supervisor/status degrades cleanly to 503
        headers = {"Authorization": "Bearer test-phase1-token"}
        h_auth = client.get("/health", headers=headers)
        self.assertEqual(h_auth.status_code, 200)
        self.assertIn("providers", h_auth.json())
        self.assertIn("version", h_auth.json())

        sup_resp = client.get("/supervisor/status", headers=headers)
        self.assertEqual(sup_resp.status_code, 503)
        self.assertFalse(sup_resp.json()["reachable"])

        apply_resp = client.post("/mutations/mut_1/apply", headers=headers)
        self.assertEqual(apply_resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()
