import json
import os
import sys
import tempfile
import unittest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from hardware_watchdog import ActuatorController, HardwareWatchdog  # noqa: E402
from supervisor import (  # noqa: E402
    ReleaseManager,
    RestartPolicy,
    Supervisor,
    SupervisorConfig,
    SupervisorDaemon,
    SupervisorSecurityError,
    resolve_supervisor_secret,
    write_signed_kill_command,
    write_signed_reset_command,
)
from supervisor.main import main as supervisor_cli_main  # noqa: E402


class Stage2SupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in ("RA_ONE_SUPERVISOR_SECRET", "RA_ONE_APPROVAL_SECRET", "RA_ONE_SUPERVISOR_REQUIRED"):
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_strict_supervisor_secret_fail_closed_and_nonce_commands(self) -> None:
        os.environ["RA_ONE_SUPERVISOR_REQUIRED"] = "true"
        with self.assertRaises(SupervisorSecurityError):
            resolve_supervisor_secret()

        os.environ["RA_ONE_SUPERVISOR_SECRET"] = "strong-supervisor-secret"
        sec = resolve_supervisor_secret()
        self.assertEqual(len(sec), 32)

        with tempfile.TemporaryDirectory() as tdir:
            cmd_path = write_signed_kill_command(state_dir=tdir, reason="test_nonce", secret=sec)
            with open(cmd_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            self.assertTrue(payload.get("nonce"))

    def test_daemon_restart_backoff_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            counter_file = os.path.join(tdir, "attempts.txt")
            script = (
                "import pathlib, sys; "
                f"p = pathlib.Path({counter_file!r}); "
                "n = int(p.read_text()) if p.exists() else 0; "
                "n += 1; p.write_text(str(n)); "
                "sys.exit(0 if n >= 3 else 1)"
            )
            sleeps: list[float] = []
            cfg = SupervisorConfig(
                state_dir=os.path.join(tdir, "sup"),
                lease_seconds=10.0,
                poll_interval_seconds=0.02,
                supervisor_secret=b"test-sec-32",
            )
            sup = Supervisor(config=cfg)
            daemon = SupervisorDaemon(
                supervisor=sup,
                restart_policy=RestartPolicy(max_restarts=3, base_backoff_seconds=0.2, backoff_multiplier=2.0),
                sleep_fn=sleeps.append,
            )
            res = daemon.run([sys.executable, "-c", script])
            self.assertEqual(res["outcome"], "done")
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["restarts"], 2)
            self.assertEqual(sleeps, [0.2, 0.4])
            events = [e["event"] for e in sup.read_events()]
            self.assertIn("daemon_restarting_child", events)
            self.assertIn("daemon_completed", events)

    def test_daemon_circuit_breaker_cuts_actuators_and_no_restart_on_kill_or_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tdir:
            secret = b"daemon-secret-32-bytes-key!"
            wd = HardwareWatchdog(secret=secret)
            act = ActuatorController(watchdog=wd)
            act.write_gpio(18, 1)

            sleeps: list[float] = []
            cfg1 = SupervisorConfig(
                state_dir=os.path.join(tdir, "s_cb"),
                lease_seconds=10.0,
                poll_interval_seconds=0.02,
                supervisor_secret=secret,
            )
            sup1 = Supervisor(config=cfg1, actuator_controller=act, watchdog=wd)
            daemon1 = SupervisorDaemon(
                supervisor=sup1,
                restart_policy=RestartPolicy(max_restarts=2, base_backoff_seconds=0.05),
                sleep_fn=sleeps.append,
            )
            res_cb = daemon1.run([sys.executable, "-c", "import sys; sys.exit(2)"])
            self.assertTrue(res_cb["killed"])
            self.assertTrue(res_cb["circuit_breaker"])
            self.assertEqual(res_cb["exit_code"], 4)
            self.assertEqual(res_cb["restarts"], 2)
            self.assertEqual(act.gpio_states[18], 0)
            self.assertTrue(act.cutoff_active)

            # Signed KILL must halt immediately with 0 restarts
            s_kill = os.path.join(tdir, "s_kill")
            write_signed_kill_command(state_dir=s_kill, reason="emergency", secret=secret)
            sup2 = Supervisor(
                config=SupervisorConfig(state_dir=s_kill, lease_seconds=10.0, poll_interval_seconds=0.02, supervisor_secret=secret)
            )
            res_kill = SupervisorDaemon(sup2, sleep_fn=sleeps.append).run([sys.executable, "-c", "import time; time.sleep(5)"])
            self.assertTrue(res_kill["killed"])
            self.assertFalse(res_kill["circuit_breaker"])
            self.assertEqual(res_kill["restarts"], 0)
            self.assertIn("signed_kill:emergency", res_kill["reason"])

            # Signed RESET triggers rollback and halts cleanly
            rel_src = os.path.join(tdir, "src_rel")
            os.makedirs(rel_src, exist_ok=True)
            with open(os.path.join(rel_src, "a.py"), "w", encoding="utf-8") as f:
                f.write("OK = 1\n")
            rel_mgr = ReleaseManager(releases_root=os.path.join(tdir, "releases"))
            rel_mgr.register_baseline(rel_src, release_name="baseline")
            s_reset = os.path.join(tdir, "s_reset")
            os.makedirs(s_reset, exist_ok=True)
            write_signed_reset_command(state_dir=s_reset, reason="rollback_now", secret=secret)
            sup3 = Supervisor(
                config=SupervisorConfig(state_dir=s_reset, lease_seconds=10.0, poll_interval_seconds=0.02, supervisor_secret=secret),
                release_manager=rel_mgr,
            )
            res_reset = SupervisorDaemon(sup3).run([sys.executable, "-c", "import sys; sys.exit(1)"])
            self.assertTrue(res_reset["killed"])
            self.assertEqual(res_reset["reason"], "signed_reset")
            self.assertFalse(os.path.exists(sup3.config.reset_cmd_path()))

            # CLI entrypoint smoke test (requires secret when RA_ONE_SUPERVISOR_REQUIRED=true)
            os.environ["RA_ONE_SUPERVISOR_SECRET"] = "cli-smoke-secret-32-bytes!"
            rc = supervisor_cli_main(
                ["--state-dir", os.path.join(tdir, "s_cli"), "--max-restarts", "1", "--", sys.executable, "-c", "print('ok')"]
            )
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
