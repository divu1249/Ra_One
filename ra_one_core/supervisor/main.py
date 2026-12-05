import argparse
import json
import os
import sys
import time
from typing import Optional

from env_manager import load_environment
from redaction import install_log_redaction
from supervisor.daemon import RestartPolicy, SupervisorDaemon
from supervisor.engine import ReleaseManager, Supervisor, SupervisorConfig, default_lease_seconds
from supervisor.ipc import SupervisorIPCServer

load_environment()
install_log_redaction()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="raone-supervisor", description="Independent Ra.One 2.0 Supervisor Daemon")
    p.add_argument("--state-dir", default="data/supervisor")
    p.add_argument("--kill-sentinel", default="")
    p.add_argument("--lease-seconds", type=float, default=default_lease_seconds())
    p.add_argument("--poll-interval", type=float, default=0.25)
    p.add_argument("--max-budget-usd", type=float, default=0.0)
    p.add_argument("--max-wall-seconds", type=float, default=0.0)
    p.add_argument("--max-restarts", type=int, default=3)
    p.add_argument("--base-backoff", type=float, default=0.5)
    p.add_argument("--max-backoff", type=float, default=30.0)
    p.add_argument("--releases-root", default="")
    p.add_argument("--candidates-root", default="")
    p.add_argument("--socket-path", default="", help="Optional Unix domain socket path for IPC mode")
    p.add_argument("--ipc-only", action="store_true", help="Serve IPC/trigger loop without launching a local child")
    p.add_argument("--exit-on-kill", action="store_true", help="Exit --ipc-only loop immediately after first enforced kill")
    p.add_argument("--allowed-uids", default="", help="Comma-separated peer UIDs authorized for IPC socket")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="Child command to supervise (after --)")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd and not args.ipc_only:
        parser.error("Provide a command to supervise after `--` or pass --ipc-only.")

    cfg = SupervisorConfig(
        state_dir=args.state_dir,
        kill_sentinel_path=args.kill_sentinel or None,
        lease_seconds=args.lease_seconds,
        poll_interval_seconds=args.poll_interval,
        max_budget_usd=args.max_budget_usd,
        max_wall_seconds=args.max_wall_seconds,
        candidates_root=args.candidates_root or os.getenv("RA_ONE_CANDIDATES_DIR", "").strip(),
    )
    rel_mgr = ReleaseManager(releases_root=args.releases_root) if args.releases_root else None
    sup = Supervisor(config=cfg, release_manager=rel_mgr)

    allowed_uids: Optional[tuple[int, ...]] = None
    if args.allowed_uids.strip():
        allowed_uids = tuple(int(x.strip()) for x in args.allowed_uids.split(",") if x.strip().isdigit())

    sock_path = (args.socket_path or os.getenv("RA_ONE_SUPERVISOR_SOCKET", "")).strip()
    ipc_server = SupervisorIPCServer(sock_path, sup.handle_ipc_request, allowed_uids=allowed_uids) if sock_path else None
    if ipc_server is not None:
        ipc_server.start()

    try:
        if args.ipc_only:
            started = time.time()
            announced_latch = False
            while True:
                reset_res = sup.check_and_apply_reset()
                if reset_res is not None:
                    started = time.time()
                    announced_latch = False
                    print(json.dumps(reset_res), flush=True)

                if sup.is_kill_latched() is not None:
                    stray = sup.enforce_stray_kill()
                    if stray or not announced_latch:
                        announced_latch = True
                        if stray:
                            print(json.dumps({"killed_stray_pids": stray}), flush=True)
                    time.sleep(args.poll_interval)
                    continue

                trig = sup.check_triggers(started, idle_without_heartbeat=True)
                if trig is not None:
                    kill_res = sup.enforce_kill(trig)
                    print(json.dumps(kill_res), flush=True)
                    announced_latch = True
                    if args.exit_on_kill:
                        return 4
                time.sleep(args.poll_interval)

        daemon = SupervisorDaemon(
            supervisor=sup,
            restart_policy=RestartPolicy(
                max_restarts=args.max_restarts,
                base_backoff_seconds=args.base_backoff,
                max_backoff_seconds=args.max_backoff,
            ),
        )
        result = daemon.run(cmd)
        print(json.dumps(result), flush=True)
        return int(result.get("exit_code", 1))
    finally:
        if ipc_server is not None:
            ipc_server.stop()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
