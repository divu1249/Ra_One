import asyncio
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.path.abspath(os.path.join(TESTS_DIR, ".."))
REPO_ROOT = os.path.abspath(os.path.join(CORE_DIR, ".."))
for p in (CORE_DIR, TESTS_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

import test_phase4_hydra_loop  # noqa: F401,E402

import cli as raone_cli  # noqa: E402
from agent_graph import build_agent_graph  # noqa: E402
from checkpoint_store import CheckpointStore  # noqa: E402
from memory_store import EpisodicMemoryStore  # noqa: E402
from supervisor import (  # noqa: E402
    Supervisor,
    SupervisorConfig,
    SupervisorIPCClient,
)


class _SlowSleepRouter:
    """Test router whose complete() stalls to exercise mid-call supervisor kill."""

    def __init__(self, sleep_seconds: float = 30.0) -> None:
        self.sleep_seconds = sleep_seconds
        self.calls = 0
        self.active_provider = "slow_test"

    def register_budget_scope(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def get_scope_usage(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"tokens_used": 0, "cost_usd": 0.0}

    def record_skill_usage(self, **_kwargs: Any) -> None:
        return None

    def get_provider_statuses(self) -> list[Any]:
        return []

    async def complete(self, **_kwargs: Any) -> Any:
        self.calls += 1
        await asyncio.sleep(self.sleep_seconds)
        raise RuntimeError("Should have been cancelled by supervisor kill before waking")


def _wait_pid_dead(pid: int, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        # Reap if it's our own direct child zombie
        try:
            wpid, _ = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                return True
        except ChildProcessError:
            pass
        time.sleep(0.05)
    return False


class Version52KillBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        for k in (
            "RA_ONE_SUPERVISOR_SOCKET",
            "RA_ONE_SUPERVISOR_SECRET",
            "RA_ONE_SUPERVISOR_REQUIRED",
            "RA_ONE_SUPERVISOR_GRACE_SECONDS",
            "RA_ONE_AGENT_UID",
        ):
            os.environ.pop(k, None)
        os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
        os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _spawn_ipc_supervisor(
        self,
        *,
        sup_dir: str,
        sock_path: str,
        sentinel: str,
        lease_seconds: float = 15.0,
        secret: str = "v52-kill-boundary-secret-32b!",
    ) -> subprocess.Popen[str]:
        env = {
            **os.environ,
            "PYTHONPATH": CORE_DIR,
            "RA_ONE_SUPERVISOR_SECRET": secret,
            "RA_ONE_SUPERVISOR_REQUIRED": "true",
        }
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "supervisor.main",
                "--ipc-only",
                "--state-dir",
                sup_dir,
                "--socket-path",
                sock_path,
                "--kill-sentinel",
                sentinel,
                "--lease-seconds",
                str(lease_seconds),
                "--poll-interval",
                "0.05",
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        deadline = time.monotonic() + 5.0
        cli = SupervisorIPCClient(socket_path=sock_path, timeout_seconds=0.5)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=1.0)
                raise AssertionError(f"Supervisor exited early rc={proc.returncode}: {out}\n{err}")
            if os.path.exists(sock_path):
                resp = cli.query_status()
                if resp.get("ok"):
                    return proc
            time.sleep(0.05)
        proc.kill()
        proc.wait(timeout=2.0)
        raise AssertionError("IPC supervisor failed to become ready in time")

    def test_k2_forged_pgid_ignored_and_setsid_grandchild_sigkilled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sup_dir = os.path.join(tmp, "sup")
            sock_path = os.path.join(tmp, "sup.sock")
            sentinel = os.path.join(sup_dir, "KILL")

            # Unit assertion: forged caller pgid in IPC register_pid is never trusted or stored
            sup_unit = Supervisor(
                config=SupervisorConfig(
                    state_dir=os.path.join(tmp, "sup_unit"),
                    supervisor_secret=b"unit-sec-32-bytes-key-value!",
                )
            )
            fake_worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"], start_new_session=True)
            try:
                resp = sup_unit.handle_ipc_request(
                    {
                        "op": "register_pid",
                        "pid": fake_worker.pid,
                        "pgid": os.getpgrp(),  # Attacker tries to target test runner's PGID
                        "run_id": "forged_pgid_test",
                        "_peer_cred": {"pid": fake_worker.pid, "uid": os.getuid(), "gid": os.getgid()},
                    }
                )
                self.assertTrue(resp["ok"])
                self.assertEqual(sup_unit._supervisor_owned_pgids, set())
                self.assertIsNone(sup_unit._registered_workers[fake_worker.pid]["pgid"])
            finally:
                fake_worker.kill()
                fake_worker.wait(timeout=2.0)

            # Live IPC supervisor + non-PID1 worker that ignores SIGTERM and forks a SIGTERM-ignoring setsid() grandchild
            sup_proc = self._spawn_ipc_supervisor(sup_dir=sup_dir, sock_path=sock_path, sentinel=sentinel)
            worker: subprocess.Popen[str] | None = None
            grand_pid: int | None = None
            try:
                ready_file = os.path.join(tmp, "ready.json")
                worker_script = (
                    "import json, os, pathlib, signal, sys, time; "
                    f"sys.path.insert(0, {CORE_DIR!r}); "
                    "from supervisor import SupervisorIPCClient; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "pid = os.fork(); "
                    "\nif pid == 0:\n"
                    "    os.setsid()\n"
                    "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    "    while True:\n"
                    "        time.sleep(1)\n"
                    "cli = SupervisorIPCClient(socket_path=" + repr(sock_path) + "); "
                    "reg = cli.call({'op': 'register_pid', 'run_id': 'k2_tree', 'pid': os.getpid(), 'pgid': 1}); "
                    "assert reg.get('ok'), reg; "
                    "hb = cli.send_heartbeat(run_id='k2_tree', seq=1, step='running'); "
                    "assert hb.get('ok'), hb; "
                    f"pathlib.Path({ready_file!r}).write_text(json.dumps({{'worker': os.getpid(), 'grandchild': pid}}), encoding='utf-8'); "
                    "time.sleep(30)"
                )
                worker = subprocess.Popen([sys.executable, "-c", worker_script], start_new_session=True)
                deadline = time.monotonic() + 5.0
                while not os.path.isfile(ready_file) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(ready_file), "Worker + setsid grandchild did not start")
                pids = json.loads(Path(ready_file).read_text(encoding="utf-8"))
                grand_pid = int(pids["grandchild"])
                self.assertNotEqual(os.getpgid(worker.pid), os.getpgid(grand_pid))

                # Trigger sentinel kill -> /proc descendants + SO_PEERCRED must SIGKILL BOTH worker and setsid grandchild
                Path(sentinel).write_text("STOP\n", encoding="utf-8")
                rc = worker.wait(timeout=4.0)
                self.assertEqual(rc, -signal.SIGKILL)
                self.assertTrue(_wait_pid_dead(grand_pid, timeout=4.0), "setsid grandchild survived supervisor SIGKILL")

                # Supervisor itself MUST remain alive (K1: supervisor does not die with agent)
                self.assertIsNone(sup_proc.poll())
                st = SupervisorIPCClient(socket_path=sock_path).query_status()
                self.assertTrue(st.get("ok"))
                self.assertTrue(st["status"].get("killed"))
                self.assertTrue(st["status"].get("reset_required"))
            finally:
                if grand_pid is not None:
                    try:
                        os.kill(grand_pid, signal.SIGKILL)
                    except OSError:
                        pass
                if worker is not None and worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=2.0)
                sup_proc.terminate()
                sup_proc.wait(timeout=3.0)
                if sup_proc.stdout is not None:
                    sup_proc.stdout.close()
                if sup_proc.stderr is not None:
                    sup_proc.stderr.close()

    def test_k2_kill_latch_refuses_start_and_resume_until_signed_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sup_dir = os.path.join(tmp, "sup")
            sock_path = os.path.join(tmp, "sup.sock")
            sentinel = os.path.join(sup_dir, "KILL")
            db_path = os.path.join(tmp, "ckpt.db")
            secret = "v52-latch-secret-32-bytes-long!"

            sup_proc = self._spawn_ipc_supervisor(
                sup_dir=sup_dir,
                sock_path=sock_path,
                sentinel=sentinel,
                secret=secret,
            )
            try:
                os.environ["RA_ONE_SUPERVISOR_SOCKET"] = sock_path
                os.environ["RA_ONE_SUPERVISOR_SECRET"] = secret
                os.environ["RA_ONE_SUPERVISOR_REQUIRED"] = "true"

                # Create a pre-existing checkpoint to prove `--resume` CANNOT auto-resume while killed
                ckpt = CheckpointStore(db_path=db_path)
                resumable_id = "run_latched_resume_1"
                ckpt.create_run(
                    run_id=resumable_id,
                    task="resume test",
                    acceptance={},
                    policy={},
                    budgets={},
                    initial_state={"run_id": resumable_id, "task": "resume test", "iteration_count": 1, "status": "acted"},
                )

                # Trigger kill sentinel & wait for supervisor to latch kill state
                Path(sentinel).write_text("STOP\n", encoding="utf-8")
                cli = SupervisorIPCClient(socket_path=sock_path)
                deadline = time.monotonic() + 4.0
                latched = False
                while time.monotonic() < deadline:
                    st = cli.query_status()
                    if st.get("ok") and st.get("status", {}).get("killed"):
                        latched = True
                        break
                    time.sleep(0.05)
                self.assertTrue(latched, "Supervisor did not latch killed state")

                # New run refused (outcome=killed, exit_code=4) even without hitting router
                slow_router = _SlowSleepRouter(sleep_seconds=30.0)
                res_new = asyncio.run(
                    raone_cli.execute_task_once(
                        task="should be refused while killed",
                        db_path=db_path,
                        supervisor_dir=sup_dir,
                        workdir=tmp,
                        jsonl=True,
                        router=slow_router,
                        memory=EpisodicMemoryStore(sqlite_path=os.path.join(tmp, "mem.db")),
                    )
                )
                self.assertEqual(res_new["outcome"], "killed")
                self.assertEqual(res_new["exit_code"], 4)
                self.assertEqual(slow_router.calls, 0)

                # Resume run refused while latched
                res_resume = asyncio.run(
                    raone_cli.execute_task_once(
                        task="resume test",
                        resume_run_id=resumable_id,
                        db_path=db_path,
                        supervisor_dir=sup_dir,
                        workdir=tmp,
                        jsonl=True,
                        router=slow_router,
                        memory=EpisodicMemoryStore(sqlite_path=os.path.join(tmp, "mem.db")),
                    )
                )
                self.assertEqual(res_resume["outcome"], "killed")
                self.assertEqual(res_resume["exit_code"], 4)
                self.assertEqual(slow_router.calls, 0)

                # Signed operator reset clears the latch over IPC
                p_reset = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(REPO_ROOT, "raone.py"),
                        "reset",
                        "--supervisor-dir",
                        sup_dir,
                        "--releases-root",
                        os.path.join(tmp, "releases"),
                        "--reason",
                        "operator_verified",
                    ],
                    cwd=REPO_ROOT,
                    env={**os.environ, "RA_ONE_SUPERVISOR_SOCKET": sock_path, "RA_ONE_SUPERVISOR_SECRET": secret},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_reset.returncode, 0, p_reset.stdout + p_reset.stderr)
                reset_out = json.loads(p_reset.stdout)
                self.assertTrue(reset_out["ok"], reset_out)

                al = cli.allow_run("after_reset")
                self.assertTrue(al.get("ok"), al)
                self.assertTrue(al.get("allowed"), al)
                self.assertFalse(al.get("killed"), al)
            finally:
                sup_proc.terminate()
                sup_proc.wait(timeout=3.0)

    def test_k2_kill_during_long_model_call_and_deadman_lease_expiry(self) -> None:
        # Part A: In-graph _run_with_heartbeat immediately cancels slow router.complete() when kill_check_fn trips
        with tempfile.TemporaryDirectory() as tmp:
            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tmp, "mem.db"))
            ckpt = CheckpointStore(db_path=os.path.join(tmp, "ckpt.db"))
            ckpt.create_run("run_mid_kill", "long llm call", {}, {}, {}, {})
            slow_router = _SlowSleepRouter(sleep_seconds=30.0)
            kill_flag = {"reason": None}

            async def _noop_emit(_t: str, _c: str) -> None:
                return None

            async def _run_and_kill() -> dict[str, Any]:
                graph = build_agent_graph(
                    router=slow_router,  # type: ignore[arg-type]
                    memory=mem,
                    emit=_noop_emit,
                    checkpoint_store=ckpt,
                    run_id="run_mid_kill",
                    kill_check_fn=lambda: kill_flag["reason"],
                )

                async def _trip() -> None:
                    await asyncio.sleep(0.25)
                    kill_flag["reason"] = "kill_sentinel:KILL"

                trip_task = asyncio.create_task(_trip())
                t0 = time.monotonic()
                out = await graph.ainvoke(
                    {
                        "run_id": "run_mid_kill",
                        "task": "long model call",
                        "iteration_count": 0,
                        "max_iterations": 3,
                        "status": "init",
                    }
                )
                await trip_task
                out["_elapsed"] = time.monotonic() - t0
                return out

            result = asyncio.run(_run_and_kill())
            self.assertEqual(result["outcome"], "killed")
            self.assertEqual(result["lifecycle_state"], "KILLED")
            self.assertLess(result["_elapsed"], 2.5, f"Expected rapid abort during long model call, took {result['_elapsed']:.2f}s")

        # Part B: Real external --ipc-only supervisor SIGKILLs hung worker on dead-man lease expiry during stalled call
        with tempfile.TemporaryDirectory() as tmp:
            sup_dir = os.path.join(tmp, "sup_dl")
            sock_path = os.path.join(tmp, "sup_dl.sock")
            sentinel = os.path.join(sup_dir, "KILL")
            sup_proc = self._spawn_ipc_supervisor(
                sup_dir=sup_dir,
                sock_path=sock_path,
                sentinel=sentinel,
                lease_seconds=0.6,
            )
            hung_worker: subprocess.Popen[str] | None = None
            try:
                hung_script = (
                    "import os, signal, sys, time; "
                    f"sys.path.insert(0, {CORE_DIR!r}); "
                    "from supervisor import SupervisorIPCClient; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"cli = SupervisorIPCClient(socket_path={sock_path!r}); "
                    "reg = cli.register_worker(run_id='hung_llm_run'); "
                    "assert reg.get('ok'), reg; "
                    "hb = cli.send_heartbeat(run_id='hung_llm_run', seq=1, step='actor_llm'); "
                    "assert hb.get('ok'), hb; "
                    "time.sleep(30)"
                )
                hung_worker = subprocess.Popen([sys.executable, "-c", hung_script], start_new_session=True)
                rc = hung_worker.wait(timeout=4.0)
                self.assertEqual(rc, -signal.SIGKILL)
                st = SupervisorIPCClient(socket_path=sock_path).query_status()
                self.assertTrue(st.get("ok"))
                self.assertTrue(st["status"].get("killed"))
                self.assertIn("dead_man_lease_expired", str(st["status"].get("kill_reason") or ""))
            finally:
                if hung_worker is not None and hung_worker.poll() is None:
                    hung_worker.kill()
                    hung_worker.wait(timeout=2.0)
                sup_proc.terminate()
                sup_proc.wait(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
