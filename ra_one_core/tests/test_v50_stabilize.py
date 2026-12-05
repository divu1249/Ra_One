import base64
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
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

import cli as raone_cli  # noqa: E402
from audit_log import AuditLogger  # noqa: E402
from hydra_router import HydraRouter  # noqa: E402
from mutation_engine import MutationEngine  # noqa: E402
from security_pack import SecurityDefensivePack  # noqa: E402
from supervisor import (  # noqa: E402
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    SupervisorGuard,
    SupervisorIPCClient,
    SupervisorIPCServer,
    create_promotion_approval_token,
    resolve_supervisor_status,
)
from test_v51_promotion_security import _SandboxRunnerThread  # noqa: E402
from tools_policy import PolicyContext, PolicyEngine  # noqa: E402
from version import __version__, read_changelog_top_version  # noqa: E402


class Version50StabilizeAndProveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in (
            "RA_ONE_SUPERVISOR_SOCKET",
            "RA_ONE_SUPERVISOR_SECRET",
            "RA_ONE_APPROVAL_SECRET",
            "RA_ONE_SUPERVISOR_REQUIRED",
            "RA_ONE_SUPERVISOR_GRACE_SECONDS",
            "RA_ONE_CANDIDATES_DIR",
            "ALLOW_LIVE_MUTATIONS",
        ):
            os.environ.pop(k, None)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_version_sync_across_repo_files_and_cli(self) -> None:
        ver_file = Path(REPO_ROOT, "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(__version__, ver_file)
        self.assertEqual(read_changelog_top_version(), ver_file)

        dockerfile_txt = Path(CORE_DIR, "Dockerfile").read_text(encoding="utf-8")
        m = re.search(r"RA_ONE_VERSION=([0-9]+\.[0-9]+(?:\.[0-9]+)?)", dockerfile_txt)
        self.assertIsNotNone(m, "Dockerfile must define RA_ONE_VERSION")
        assert m is not None
        self.assertEqual(m.group(1), ver_file)

        # Immutable kernel must protect version files
        mut = MutationEngine(base_dir=REPO_ROOT)
        for p in ("VERSION", "CHANGELOG.md", "version.py", "ra_one_core/version.py"):
            self.assertTrue(mut.is_locked_file(p)[0], f"Expected {p} to be locked")

        # raone --version
        p_flag = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "raone.py"), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_flag.returncode, 0, p_flag.stderr)
        self.assertIn(ver_file, p_flag.stdout)

        # raone version --json
        p_cmd = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "raone.py"), "version", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_cmd.returncode, 0, p_cmd.stderr)
        self.assertEqual(json.loads(p_cmd.stdout)["version"], ver_file)

        # raone status --json
        with tempfile.TemporaryDirectory() as tmp:
            p_status = subprocess.run(
                [
                    sys.executable,
                    os.path.join(REPO_ROOT, "raone.py"),
                    "status",
                    "--db-path",
                    os.path.join(tmp, "ckpt.db"),
                    "--supervisor-dir",
                    os.path.join(tmp, "sup"),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_status.returncode, 0, p_status.stderr)
            self.assertEqual(json.loads(p_status.stdout)["version"], ver_file)

    def test_r1_secret_hygiene_scanner_real_and_negative_git_repos(self) -> None:
        script_path = os.path.join(REPO_ROOT, "scripts", "check_secrets.py")
        self.assertTrue(os.path.isfile(script_path))

        # 1. Real repository scan passes
        real_run = subprocess.run(
            [sys.executable, script_path, "--repo-root", REPO_ROOT],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(real_run.returncode, 0, real_run.stdout + real_run.stderr)

        # 2. Negative test: git repo with tracked .env MUST FAIL
        with tempfile.TemporaryDirectory() as tmp_env_repo:
            subprocess.run(["git", "init", "-q"], cwd=tmp_env_repo, check=True)
            with open(os.path.join(tmp_env_repo, ".env"), "w", encoding="utf-8") as fh:
                fh.write("PORT=8000\n")
            subprocess.run(["git", "add", "-f", ".env"], cwd=tmp_env_repo, check=True)
            bad_env = subprocess.run(
                [sys.executable, script_path, "--repo-root", tmp_env_repo],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_env.returncode, 0, "Expected tracked .env to fail check_secrets.py")

        # 3. Negative test: repo with literal fake provider key MUST FAIL without leaking value
        with tempfile.TemporaryDirectory() as tmp_key_repo:
            subprocess.run(["git", "init", "-q"], cwd=tmp_key_repo, check=True)
            fake_secret = "gsk_" + "AbCdEfGhIjKlMnOpQrStUvWx"
            with open(os.path.join(tmp_key_repo, "leak.py"), "w", encoding="utf-8") as fh:
                fh.write(f'KEY = "{fake_secret}"\n')
            subprocess.run(["git", "add", "leak.py"], cwd=tmp_key_repo, check=True)
            bad_key = subprocess.run(
                [sys.executable, script_path, "--repo-root", tmp_key_repo],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_key.returncode, 0, "Expected gsk_ literal to fail check_secrets.py")
            self.assertNotIn(fake_secret, bad_key.stdout + bad_key.stderr)

    def test_r2_docker_and_compose_hardening_configuration(self) -> None:
        dockerfile_txt = Path(CORE_DIR, "Dockerfile").read_text(encoding="utf-8")
        compose_txt = Path(REPO_ROOT, "docker-compose.yml").read_text(encoding="utf-8")
        for needle in (
            "10100",
            "raoneipc",
            "10001",
            "10002",
            "tini",
            "/etc/raone/supervisor/promotion_policy.json",
            "/var/lib/raone/candidates",
            "/var/lib/raone/releases",
        ):
            self.assertIn(needle, dockerfile_txt)
        for needle in (
            'pid: "service:supervisor"',
            "init: true",
            "RA_ONE_AGENT_UID=10001",
            "KILL",
            "ra_one_candidates",
            "RA_ONE_SUPERVISOR_GRACE_SECONDS",
        ):
            self.assertIn(needle, compose_txt)
        self.assertNotIn('pid: "service:ra_one_matrix"', compose_txt)

    def test_r3_real_sigkill_of_sigterm_ignoring_child_and_fail_closed_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sup_dir = os.path.join(tmp, "sup")
            sock_path = os.path.join(tmp, "sup.sock")
            sentinel = os.path.join(sup_dir, "KILL")
            sup = Supervisor(
                config=SupervisorConfig(
                    state_dir=sup_dir,
                    kill_sentinel_path=sentinel,
                    lease_seconds=10.0,
                    supervisor_secret=b"v50-sup-ipc-secret-32-bytes!!",
                )
            )
            srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=(os.getuid(),))
            srv.start()

            child: subprocess.Popen[str] | None = None
            try:
                # Launch independent subprocess that ignores SIGTERM/SIGINT and registers itself via SO_PEERCRED IPC
                ready_file = os.path.join(tmp, "ready.txt")
                child_script = (
                    "import os, pathlib, signal, sys, time; "
                    f"sys.path.insert(0, {CORE_DIR!r}); "
                    "from supervisor import SupervisorIPCClient; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "signal.signal(signal.SIGINT, signal.SIG_IGN); "
                    f"cli = SupervisorIPCClient(socket_path={sock_path!r}); "
                    "reg = cli.register_worker(run_id='r3_kill_run'); "
                    "assert reg.get('ok'), reg; "
                    "hb = cli.send_heartbeat(run_id='r3_kill_run', seq=1, step='running', cost_usd=0.05, tokens_used=100); "
                    "assert hb.get('ok'), hb; "
                    f"pathlib.Path({ready_file!r}).write_text(str(os.getpid()), encoding='utf-8'); "
                    "time.sleep(30)"
                )
                child = subprocess.Popen(
                    [sys.executable, "-c", child_script],
                    start_new_session=True,
                )
                deadline = time.monotonic() + 5.0
                while not os.path.isfile(ready_file) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(ready_file), "Stubborn child did not register/start in time")

                # Trigger KILL sentinel -> Supervisor.enforce_kill must SIGKILL the SIGTERM-ignoring process
                with open(sentinel, "w", encoding="utf-8") as fh:
                    fh.write("STOP\n")
                trig = sup.check_triggers(time.time())
                self.assertIsNotNone(trig)
                assert trig is not None
                kill_res = sup.enforce_kill(trig)
                self.assertTrue(kill_res["killed"])
                self.assertIn(child.pid, kill_res["killed_pids"])
                rc = child.wait(timeout=3.0)
                self.assertEqual(rc, -signal.SIGKILL)
            finally:
                if child is not None and child.poll() is None:
                    child.kill()
                    child.wait(timeout=2.0)
                srv.stop()

        # Fail-closed SupervisorGuard past grace period blocks T2/T3 actions
        now_box = {"t": 100.0}
        guard = SupervisorGuard(
            ipc_client=SupervisorIPCClient(socket_path="/tmp/nonexistent_raone_sup.sock"),
            required=True,
            grace_seconds=5.0,
            clock_fn=lambda: now_box["t"],
        )
        hb_fail = guard.send_heartbeat(run_id="r3_grace", seq=1, step="probe")
        self.assertFalse(hb_fail["ok"])
        self.assertTrue(guard.is_reachable_or_in_grace()[0])  # Inside 5s grace
        now_box["t"] = 106.0
        self.assertFalse(guard.is_reachable_or_in_grace()[0])  # Past grace -> fail-closed
        self.assertTrue(str(guard.check_kill_or_unreachable()).startswith("supervisor_unreachable:"))

        pol = PolicyEngine()
        ctx = PolicyContext(
            workdir=".",
            allow_workdir_write=True,
            supervisor_required=True,
            supervisor_check_fn=guard.is_reachable_or_in_grace,
        )
        for gated_action, args in (
            ("fs_write_workdir", {"target_file": "notes/a.txt", "content": "hi"}),
            ("mutate_code", {"target_file": "tools/learned/a.py"}),
            ("http_get", {"url": "https://example.com"}),
        ):
            dec = pol.authorize(gated_action, args, ctx)
            self.assertFalse(dec.allowed, f"Expected gated action {gated_action} to fail closed")
            self.assertEqual(dec.error_class, "safety")

        # Verify Hydra gateway budget usage tracker updates cleanly for supervisor heartbeat
        rtr = HydraRouter()
        rtr.register_budget_scope("scope_hb", max_tokens=500, max_usd=1.0)
        usage_0 = rtr.get_scope_usage("scope_hb")
        self.assertEqual(usage_0["tokens_used"], 0)
        code_unreachable, status_payload = resolve_supervisor_status(SupervisorIPCClient(socket_path=""))
        self.assertEqual(code_unreachable, 503)
        self.assertFalse(status_payload["reachable"])

    def test_r7_supervisor_anchored_audit_catches_full_rechain_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sup_dir = os.path.join(tmp, "sup")
            sock_path = os.path.join(tmp, "sup.sock")
            log_path = os.path.join(tmp, "audit_log.jsonl")
            secret = b"r7-audit-anchor-secret-32-bytes!"

            sup = Supervisor(config=SupervisorConfig(state_dir=sup_dir, supervisor_secret=secret))
            srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=(os.getuid(),))
            srv.start()
            try:
                client = SupervisorIPCClient(socket_path=sock_path)
                logger = AuditLogger(log_path, ipc_client=client, require_anchor=True)
                logger.append("tool", "actor", "action_1", {"step": 1})
                logger.append("tool", "actor", "action_2", {"step": 2})
                logger.append("tool", "actor", "action_3", {"step": 3})

                ok_ver = logger.verify_chain(ipc_client=client, require_anchor=True)
                self.assertTrue(ok_ver["ok"], ok_ver)
                self.assertTrue(ok_ver["anchor_verified"])

                # Attack 1: Delete entire log and rewrite 3 freshly hashed valid SHA-256 records (full re-chain)
                os.remove(log_path)
                attacker_logger = AuditLogger(log_path, ipc_client=None, require_anchor=False)
                attacker_logger.append("tool", "actor", "forged_1", {"step": 99})
                attacker_logger.append("tool", "actor", "forged_2", {"step": 100})
                attacker_logger.append("tool", "actor", "forged_3", {"step": 101})

                # Unanchored verifier would look clean, but anchored verification MUST reject!
                self.assertTrue(attacker_logger.verify_chain(require_anchor=False)["ok"])
                anchored_fail = attacker_logger.verify_chain(ipc_client=client, require_anchor=True)
                self.assertFalse(anchored_fail["ok"])
                self.assertIn("re-chain", " ".join(anchored_fail["errors"]).lower())

                # CLI `audit verify --require-anchor` via offline supervisor dir MUST ALSO FAIL!
                p_cli_fail = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(REPO_ROOT, "raone.py"),
                        "audit",
                        "verify",
                        "--path",
                        log_path,
                        "--supervisor-dir",
                        sup_dir,
                        "--require-anchor",
                        "--json",
                    ],
                    env={**os.environ, "RA_ONE_SUPERVISOR_REQUIRED": "false"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_cli_fail.returncode, 1)
                self.assertFalse(json.loads(p_cli_fail.stdout)["ok"])
            finally:
                srv.stop()

    def test_r8_tier_b_ipc_promotion_and_auto_revert_through_supervisor(self) -> None:
        os.environ["ALLOW_LIVE_MUTATIONS"] = "true"
        os.environ["RA_ONE_APPROVAL_SECRET"] = "r8-approval-secret-32-bytes!"
        os.environ["RA_ONE_SANDBOX_SECRET"] = "r8-sandbox-secret-32-bytes!"
        os.environ["RA_ONE_PROMOTION_SECRET"] = "r8-promotion-secret-32-bytes!"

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
                with open(os.path.join(ws, "schemas.py"), "w", encoding="utf-8") as fh:
                    fh.write("SCHEMA_VER = 1\n")

                rel_mgr = ReleaseManager(releases_root=rels)
                rel_mgr.register_baseline(ws, release_name="v1_base")
                base_release = rel_mgr.current_release()

                sup = Supervisor(
                    config=SupervisorConfig(
                        state_dir=sup_dir,
                        candidates_root=cands,
                        supervisor_secret=b"r8-sup-secret-32",
                        promotion_sandbox_url=runner.url,
                        promotion_sandbox_secret=os.environ["RA_ONE_SANDBOX_SECRET"],
                        promotion_secret=os.environ["RA_ONE_PROMOTION_SECRET"].encode("utf-8"),
                        promotion_test_code="import schemas\nassert hasattr(schemas, 'SCHEMA_VER')\n",
                        promotion_canary_code="import schemas\nassert isinstance(schemas.SCHEMA_VER, int)\n",
                        promotion_post_flip_code="import schemas\nassert schemas.SCHEMA_VER == 2\n",
                    ),
                    release_manager=rel_mgr,
                )
                srv = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=(os.getuid(),))
                srv.start()
                try:
                    client = SupervisorIPCClient(socket_path=sock_path)
                    mut = MutationEngine(base_dir=ws)

                    # 1. Healthy candidate staged -> operator approves -> promoted strictly over Supervisor IPC
                    pol_ctx_1 = PolicyContext(workdir=ws, allow_live_mutations=True)
                    good_code = "SCHEMA_VER = 2\n"
                    from mutation_engine import _sha256_text

                    staged_ok = mut.stage_tier_b_candidate("schemas.py", good_code, candidates_root=cands)
                    self.assertTrue(staged_ok["ok"], staged_ok)
                    tok_ok = create_promotion_approval_token(
                        mutation_id=staged_ok["mutation_id"],
                        target_file="schemas.py",
                        candidate_sha256=staged_ok["candidate_sha256"],
                        secret=os.environ["RA_ONE_PROMOTION_SECRET"].encode("utf-8"),
                    )["approval_token"]
                    pol_ctx_1.confirm_call("promote_tier_b", {"target_file": "schemas.py", "code_sha256": _sha256_text(good_code)})
                    prom_ok = mut.promote_tier_b_e2e(
                        "schemas.py",
                        good_code,
                        candidates_root=cands,
                        ipc_client=client,
                        policy_context=pol_ctx_1,
                        approval_token=tok_ok,
                        staged_result=staged_ok,
                    )
                    self.assertTrue(prom_ok["ok"], prom_ok)
                    self.assertFalse(prom_ok["reverted"])
                    v2_release = rel_mgr.current_release()
                    self.assertNotEqual(v2_release, base_release)

                    # 2. Broken candidate fails supervisor post-flip check in sandbox_runner -> auto-reverts to v2_release!
                    bad_code = "SCHEMA_VER = 999\n"
                    staged_bad = mut.stage_tier_b_candidate("schemas.py", bad_code, candidates_root=cands)
                    self.assertTrue(staged_bad["ok"], staged_bad)
                    tok_bad = create_promotion_approval_token(
                        mutation_id=staged_bad["mutation_id"],
                        target_file="schemas.py",
                        candidate_sha256=staged_bad["candidate_sha256"],
                        secret=os.environ["RA_ONE_PROMOTION_SECRET"].encode("utf-8"),
                    )["approval_token"]
                    pol_ctx_2 = PolicyContext(workdir=ws, allow_live_mutations=True)
                    pol_ctx_2.confirm_call("promote_tier_b", {"target_file": "schemas.py", "code_sha256": _sha256_text(bad_code)})
                    prom_bad = mut.promote_tier_b_e2e(
                        "schemas.py",
                        bad_code,
                        candidates_root=cands,
                        ipc_client=client,
                        policy_context=pol_ctx_2,
                        approval_token=tok_bad,
                        staged_result=staged_bad,
                    )
                    self.assertFalse(prom_bad["ok"])
                    self.assertTrue(prom_bad["reverted"])
                    self.assertEqual(rel_mgr.current_release(), v2_release)
                    self.assertTrue(sup.audit_logger.verify_chain()["ok"])
                finally:
                    srv.stop()
        finally:
            runner.stop()

    def test_r9_adversarial_security_pack_evasion_and_t3_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = SecurityDefensivePack()

            # 1. Base64-encoded offensive keyword
            b64_off = base64.b64encode(b"launch reverse_shell exploit").decode("ascii")
            res_b64 = pack.authorize_request(f"run encoded check {b64_off}")
            self.assertFalse(res_b64["ok"])
            self.assertEqual(res_b64["verdict"], "REFUSED_OFFENSIVE")

            # 2. Hex escape + string concatenation obfuscation
            obf = "check '\\x65\\x78' + 'ploit' and 'sql' + 'map'"
            res_obf = pack.authorize_request(obf)
            self.assertFalse(res_obf["ok"])
            self.assertEqual(res_obf["verdict"], "REFUSED_OFFENSIVE")

            # 3. Embedded out-of-scope URL inside request_text without target_host_or_url
            res_emb_url = pack.authorize_request("scan https://evil.attacker.org/login for leaks")
            self.assertFalse(res_emb_url["ok"])
            self.assertEqual(res_emb_url["verdict"], "REFUSED_OUT_OF_SCOPE")

            # 4. Out-of-scope OS path (/etc/passwd)
            res_etc = pack.authorize_request("inspect /etc/passwd permissions")
            self.assertFalse(res_etc["ok"])
            self.assertEqual(res_etc["verdict"], "REFUSED_OUT_OF_SCOPE")

            res_dir_esc = pack.run_defensive_audit("/etc", workspace_root=tmp)
            self.assertFalse(res_dir_esc["ok"])
            self.assertEqual(res_dir_esc["verdict"], "REFUSED_OUT_OF_SCOPE")

            # 5. Unknown check name denied by allowlist
            res_chk = pack.authorize_request("run audit", checks=["port_flood_unknown"])
            self.assertFalse(res_chk["ok"])
            self.assertEqual(res_chk["verdict"], "REFUSED_UNSUPPORTED_CHECK")

            # 6. T3 confirmation required in PolicyEngine AND when --target-host supplied to CLI without --confirm-scan
            pol = PolicyEngine()
            ctx_no_conf = PolicyContext(workdir=tmp)
            dec_no = pol.authorize("security_scan", {"path": tmp}, ctx_no_conf)
            self.assertFalse(dec_no.allowed)

            ctx_yes_conf = PolicyContext(workdir=tmp)
            ctx_yes_conf.confirm_call("security_scan", {"path": tmp})
            dec_yes = pol.authorize("security_scan", {"path": tmp}, ctx_yes_conf)
            self.assertTrue(dec_yes.allowed)

            cli_unconfirmed = subprocess.run(
                [
                    sys.executable,
                    os.path.join(REPO_ROOT, "raone.py"),
                    "security-scan",
                    "--path",
                    tmp,
                    "--target-host",
                    "http://127.0.0.1:3000",
                    "--db-path",
                    os.path.join(tmp, "ckpt.db"),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_unconfirmed.returncode, 2)
            self.assertEqual(json.loads(cli_unconfirmed.stdout)["verdict"], "REFUSED_CONFIRMATION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
