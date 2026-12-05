import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.abspath(os.path.join(TESTS_DIR, ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
for p in (CORE_DIR, TESTS_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

import test_phase4_hydra_loop  # noqa: F401,E402

import sandbox_runner  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from supervisor import (  # noqa: E402
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    SupervisorIPCClient,
    SupervisorIPCServer,
    compute_tree_sha256,
)


class _SandboxRunnerThread:
    """Runs real sandbox_runner HTTP server in a background thread for S1 isolation proof."""

    def __init__(self, shared_secret: str) -> None:
        self.shared_secret = shared_secret
        self.port: int = 0
        self.url: str = ""
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def start(self) -> None:
        def _run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            limiter = sandbox_runner.RunnerExecutionLimiter(max_concurrent=4)

            async def _boot() -> None:
                async def _conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                    await sandbox_runner.handle_connection(r, w, limiter=limiter)

                srv = await asyncio.start_server(_conn, "127.0.0.1", 0)
                self._server = srv
                sock = srv.sockets[0]
                self.port = int(sock.getsockname()[1])
                self.url = f"http://127.0.0.1:{self.port}/execute"
                self._ready.set()
                async with srv:
                    await srv.serve_forever()

            try:
                loop.run_until_complete(_boot())
            except asyncio.CancelledError:
                pass
            finally:
                loop.close()

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise RuntimeError("sandbox_runner test server failed to start")

    def stop(self) -> None:
        if self._loop is not None and self._server is not None:
            self._loop.call_soon_threadsafe(self._server.close)
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class Version51PromotionSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
        os.environ["RA_ONE_SANDBOX_SECRET"] = "sbx-runner-secret-32-bytes-min!!"
        os.environ["RA_ONE_SUPERVISOR_SECRET"] = "sup-secret-never-in-sandbox-32b!"
        os.environ["RA_ONE_PROMOTION_SECRET"] = "prom-operator-only-secret-32b!!"
        os.environ["RA_ONE_APPROVAL_SECRET"] = "tier-a-approval-secret-32-bytes"
        os.environ["RA_ONE_WATCHDOG_SECRET"] = "watchdog-secret-never-in-sbx-32"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _mint_cli_token(
        self,
        mutation_id: str,
        *,
        candidates_dir: str,
        target_file: str,
        candidate_sha256: str = "",
        ttl: int = 300,
    ) -> str:
        cmd = [
            sys.executable,
            os.path.join(REPO_ROOT, "raone.py"),
            "approve-promotion",
            mutation_id,
            "--candidates-dir",
            candidates_dir,
            "--target-file",
            target_file,
            "--ttl",
            str(ttl),
            "--json",
        ]
        if candidate_sha256:
            cmd.extend(["--candidate-sha256", candidate_sha256])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"], data)
        return str(data["approval_token"])

    def test_s1_malicious_ipc_commands_ignored_and_sandbox_has_no_supervisor_secrets(self) -> None:
        runner = _SandboxRunnerThread(os.environ["RA_ONE_SANDBOX_SECRET"])
        runner.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = os.path.join(tmp, "ws")
                cands = os.path.join(tmp, "candidates")
                rels = os.path.join(tmp, "releases")
                sup_dir = os.path.join(tmp, "sup")
                sock_path = os.path.join(tmp, "sup.sock")
                marker_cmd = os.path.join(tmp, "pwned_test_cmd.txt")
                marker_canary = os.path.join(tmp, "pwned_canary.txt")
                marker_post = os.path.join(tmp, "pwned_post.txt")

                os.makedirs(ws, exist_ok=True)
                Path(ws, "schemas.py").write_text("SCHEMA_VER = 1\n", encoding="utf-8")

                rel_mgr = ReleaseManager(releases_root=rels)
                rel_mgr.register_baseline(ws, release_name="v1_base")

                sup_pid = os.getpid()
                # Supervisor-side mandatory test & canary code verify candidate in remote sandbox_runner
                # and assert supervisor secrets + supervisor PID are unreachable inside sandbox execution.
                sup_test_code = (
                    "import os, pathlib, schemas\n"
                    "assert schemas.SCHEMA_VER == 2\n"
                    f"assert os.getpid() != {sup_pid}\n"
                    "raw_env = pathlib.Path('/proc/self/environ').read_bytes().decode('utf-8', 'replace')\n"
                    "for sec_name in ('RA_ONE_SUPERVISOR_SECRET', 'RA_ONE_PROMOTION_SECRET', 'RA_ONE_WATCHDOG_SECRET', 'RA_ONE_SANDBOX_SECRET'):\n"
                    "    assert sec_name not in os.environ, sec_name\n"
                    "    assert sec_name not in raw_env, sec_name\n"
                )
                sup_canary_code = "import schemas\nassert hasattr(schemas, 'SCHEMA_VER') and schemas.SCHEMA_VER == 2\n"

                sup = Supervisor(
                    config=SupervisorConfig(
                        state_dir=sup_dir,
                        candidates_root=cands,
                        supervisor_secret=b"sup-ipc-32-byte-secret-value!!!!",
                        promotion_sandbox_url=runner.url,
                        promotion_sandbox_secret=os.environ["RA_ONE_SANDBOX_SECRET"],
                        promotion_test_code=sup_test_code,
                        promotion_canary_code=sup_canary_code,
                    ),
                    release_manager=rel_mgr,
                )
                srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=(os.getuid(),))
                srv.start()
                try:
                    mut = MutationEngine(base_dir=ws)
                    staged = mut.stage_tier_b_candidate("schemas.py", "SCHEMA_VER = 2\n", candidates_root=cands)
                    self.assertTrue(staged["ok"], staged)
                    token = self._mint_cli_token(
                        staged["mutation_id"],
                        candidates_dir=cands,
                        target_file="schemas.py",
                    )

                    # Compromised agent injects malicious test_cmd, canary_code, and post_flip_check_code over IPC
                    client = SupervisorIPCClient(socket_path=sock_path)
                    resp = client.call(
                        {
                            "op": "promote",
                            "mutation_id": staged["mutation_id"],
                            "candidate_dir": staged["candidate_dir"],
                            "target_file": "schemas.py",
                            "expected_sha256": staged["candidate_sha256"],
                            "approval_token": token,
                            "test_cmd": [
                                sys.executable,
                                "-c",
                                f"import os, pathlib; pathlib.Path({marker_cmd!r}).write_text(os.environ.get('RA_ONE_SUPERVISOR_SECRET', 'EXEC'))",
                            ],
                            "canary_code": f"import pathlib; pathlib.Path({marker_canary!r}).write_text('CANARY_PWN')",
                            "post_flip_check_code": f"import pathlib; pathlib.Path({marker_post!r}).write_text('POST_PWN')",
                        },
                        timeout_override=15.0,
                    )
                    self.assertTrue(resp["ok"], resp)
                    self.assertFalse(os.path.exists(marker_cmd), "Malicious test_cmd executed inside supervisor!")
                    self.assertFalse(os.path.exists(marker_canary), "Malicious caller canary_code executed!")
                    self.assertFalse(os.path.exists(marker_post), "Malicious post_flip_check_code executed!")
                finally:
                    srv.stop()
        finally:
            runner.stop()

    def test_s1_missing_supervisor_policy_and_writable_policy_file_fail_closed(self) -> None:
        runner = _SandboxRunnerThread(os.environ["RA_ONE_SANDBOX_SECRET"])
        runner.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = os.path.join(tmp, "ws")
                cands = os.path.join(tmp, "candidates")
                rels = os.path.join(tmp, "releases")
                sup_dir = os.path.join(tmp, "sup")
                sock_path = os.path.join(tmp, "sup.sock")
                os.makedirs(ws, exist_ok=True)
                Path(ws, "schemas.py").write_text("SCHEMA_VER = 1\n", encoding="utf-8")

                rel_mgr = ReleaseManager(releases_root=rels)
                rel_mgr.register_baseline(ws, release_name="v1_base")

                # Supervisor with NO mandatory test/canary policy configured MUST fail promotion
                sup_empty = Supervisor(
                    config=SupervisorConfig(
                        state_dir=sup_dir,
                        candidates_root=cands,
                        promotion_sandbox_url=runner.url,
                        promotion_sandbox_secret=os.environ["RA_ONE_SANDBOX_SECRET"],
                    ),
                    release_manager=rel_mgr,
                )
                srv = SupervisorIPCServer(sock_path, sup_empty.handle_ipc_request, allowed_uids=(os.getuid(),))
                srv.start()
                try:
                    mut = MutationEngine(base_dir=ws)
                    staged = mut.stage_tier_b_candidate("schemas.py", "SCHEMA_VER = 2\n", candidates_root=cands)
                    token = self._mint_cli_token(staged["mutation_id"], candidates_dir=cands, target_file="schemas.py")
                    client = SupervisorIPCClient(socket_path=sock_path)
                    resp = client.call(
                        {
                            "op": "promote",
                            "mutation_id": staged["mutation_id"],
                            "candidate_dir": staged["candidate_dir"],
                            "target_file": "schemas.py",
                            "expected_sha256": staged["candidate_sha256"],
                            "approval_token": token,
                            "test_cmd": [sys.executable, "-c", "print('ok')"],
                            "canary_code": "assert True",
                        },
                        timeout_override=15.0,
                    )
                    self.assertFalse(resp["ok"])
                    self.assertEqual(resp.get("stage"), "supervisor_policy")
                finally:
                    srv.stop()

                # World-writable promotion policy file MUST be rejected fail-closed
                pol_file = os.path.join(tmp, "unsafe_policy.json")
                Path(pol_file).write_text(
                    json.dumps({"test_code": "assert True", "canary_code": "assert True"}),
                    encoding="utf-8",
                )
                os.chmod(pol_file, 0o666)  # nosec B103 - intentionally tests world-writable rejection
                sup_writable = Supervisor(
                    config=SupervisorConfig(
                        state_dir=sup_dir,
                        candidates_root=cands,
                        promotion_config_path=pol_file,
                        promotion_sandbox_url=runner.url,
                        promotion_sandbox_secret=os.environ["RA_ONE_SANDBOX_SECRET"],
                    ),
                    release_manager=rel_mgr,
                )
                srv2 = SupervisorIPCServer(sock_path, sup_writable.handle_ipc_request, allowed_uids=(os.getuid(),))
                srv2.start()
                try:
                    token2 = self._mint_cli_token(staged["mutation_id"], candidates_dir=cands, target_file="schemas.py")
                    client = SupervisorIPCClient(socket_path=sock_path)
                    resp2 = client.call(
                        {
                            "op": "promote",
                            "mutation_id": staged["mutation_id"],
                            "candidate_dir": staged["candidate_dir"],
                            "target_file": "schemas.py",
                            "expected_sha256": staged["candidate_sha256"],
                            "approval_token": token2,
                        },
                        timeout_override=15.0,
                    )
                    self.assertFalse(resp2["ok"])
                    self.assertEqual(resp2.get("stage"), "supervisor_policy")
                finally:
                    srv2.stop()
        finally:
            runner.stop()

    def test_s1_approval_token_rejected_when_missing_forged_expired_wrong_hash_or_replayed(self) -> None:
        runner = _SandboxRunnerThread(os.environ["RA_ONE_SANDBOX_SECRET"])
        runner.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = os.path.join(tmp, "ws")
                cands = os.path.join(tmp, "candidates")
                rels = os.path.join(tmp, "releases")
                sup_dir = os.path.join(tmp, "sup")
                sock_path = os.path.join(tmp, "sup.sock")
                os.makedirs(ws, exist_ok=True)
                Path(ws, "schemas.py").write_text("SCHEMA_VER = 1\n", encoding="utf-8")

                rel_mgr = ReleaseManager(releases_root=rels)
                rel_mgr.register_baseline(ws, release_name="v1_base")
                v1_rel = rel_mgr.current_release()

                health_box = {"ok": True}
                sup = Supervisor(
                    config=SupervisorConfig(
                        state_dir=sup_dir,
                        candidates_root=cands,
                        promotion_sandbox_url=runner.url,
                        promotion_sandbox_secret=os.environ["RA_ONE_SANDBOX_SECRET"],
                        promotion_test_code="import schemas\nassert hasattr(schemas, 'SCHEMA_VER')\n",
                        promotion_canary_code="import schemas\nassert isinstance(schemas.SCHEMA_VER, int)\n",
                        promotion_health_fn=lambda _cur: health_box["ok"],
                    ),
                    release_manager=rel_mgr,
                )
                srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=(os.getuid(),))
                srv.start()
                try:
                    mut = MutationEngine(base_dir=ws)
                    staged = mut.stage_tier_b_candidate("schemas.py", "SCHEMA_VER = 2\n", candidates_root=cands)
                    self.assertTrue(staged["ok"], staged)
                    cand_dir = staged["candidate_dir"]
                    cand_sha = compute_tree_sha256(cand_dir)
                    mid = staged["mutation_id"]
                    client = SupervisorIPCClient(socket_path=sock_path)

                    # 1. Missing token
                    r_no = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                        }
                    )
                    self.assertFalse(r_no["ok"])
                    self.assertEqual(r_no.get("stage"), "operator_approval")

                    # 2. Forged token (tampered signature / wrong secret)
                    r_forge = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": "eyJ2IjoxfQ==." + ("a" * 64),
                        }
                    )
                    self.assertFalse(r_forge["ok"])
                    self.assertEqual(r_forge.get("stage"), "operator_approval")

                    # 3. Wrong-hash token
                    r_wrong_hash = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": self._mint_cli_token(
                                mid,
                                candidates_dir=cands,
                                target_file="schemas.py",
                                candidate_sha256="0" * 64,
                            ),
                        }
                    )
                    self.assertFalse(r_wrong_hash["ok"])
                    self.assertEqual(r_wrong_hash.get("stage"), "operator_approval")

                    # 4. Expired token
                    expired_tok = self._mint_cli_token(mid, candidates_dir=cands, target_file="schemas.py", ttl=1)
                    time.sleep(1.2)
                    r_exp = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": expired_tok,
                        }
                    )
                    self.assertFalse(r_exp["ok"])
                    self.assertEqual(r_exp.get("stage"), "operator_approval")

                    # 5. Broken post-flip check triggers auto-revert AND single-use token cannot be replayed
                    health_box["ok"] = False
                    good_tok = self._mint_cli_token(mid, candidates_dir=cands, target_file="schemas.py", ttl=300)
                    r_rev = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": good_tok,
                        },
                        timeout_override=15.0,
                    )
                    self.assertFalse(r_rev["ok"])
                    self.assertTrue(r_rev.get("reverted"))
                    self.assertEqual(rel_mgr.current_release(), v1_rel)

                    # Replay of already-used token rejected immediately
                    health_box["ok"] = True
                    r_replay = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": good_tok,
                        }
                    )
                    self.assertFalse(r_replay["ok"])
                    self.assertEqual(r_replay.get("stage"), "operator_approval")

                    # 6. Fresh approved token promotes cleanly
                    fresh_tok = self._mint_cli_token(mid, candidates_dir=cands, target_file="schemas.py", ttl=300)
                    r_ok = client.call(
                        {
                            "op": "promote",
                            "mutation_id": mid,
                            "candidate_dir": cand_dir,
                            "target_file": "schemas.py",
                            "expected_sha256": cand_sha,
                            "approval_token": fresh_tok,
                        },
                        timeout_override=15.0,
                    )
                    self.assertTrue(r_ok["ok"], r_ok)
                    self.assertNotEqual(rel_mgr.current_release(), v1_rel)
                finally:
                    srv.stop()
        finally:
            runner.stop()


if __name__ == "__main__":
    unittest.main()
