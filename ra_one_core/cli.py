import argparse
import asyncio
import json
import os
import re
import sys
import time
from typing import Any, Optional

from checkpoint_store import CheckpointStore, resolve_exit_code
from supervisor import (
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    write_heartbeat,
    write_signed_kill_command,
    write_signed_reset_command,
)


def parse_budget_usd(raw: Optional[str]) -> float:
    if not raw or not raw.strip():
        return 0.0
    cleaned = raw.strip().lower().replace("usd", "").replace("$", "").strip()
    val = float(cleaned)
    if val < 0:
        raise ValueError("Budget cannot be negative.")
    return val


def parse_duration_seconds(raw: Optional[str], default: float = 180.0) -> float:
    if not raw or not raw.strip():
        return default
    s = raw.strip().lower()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ms|s|m|h)?", s)
    if not m:
        raise ValueError(f"Invalid duration '{raw}'. Expected e.g. 30m, 180s, 1h.")
    num = float(m.group(1))
    unit = m.group(2) or "s"
    if unit == "ms":
        return max(0.1, num / 1000.0)
    if unit == "s":
        return max(1.0, num)
    if unit == "m":
        return max(1.0, num * 60.0)
    if unit == "h":
        return max(1.0, num * 3600.0)
    return default


def _emit_jsonl(event_type: str, content: str, run_id: str, jsonl: bool) -> None:
    if jsonl:
        print(json.dumps({"ts": time.time(), "run_id": run_id, "type": event_type, "content": content}), flush=True)
    else:
        print(f"[{event_type.upper()}] {content}", flush=True)


async def execute_task_once(
    task: str,
    acceptance: Optional[Any] = None,
    budget_usd: float = 0.0,
    wall_seconds: float = 180.0,
    max_iterations: int = 5,
    allow_net: Optional[list[str]] = None,
    allow_pins: Optional[list[int]] = None,
    allow_serial: Optional[list[str]] = None,
    confirm_actions: Optional[list[str]] = None,
    resume_run_id: Optional[str] = None,
    db_path: str = "data/ra_one_checkpoints.db",
    supervisor_dir: str = "data/supervisor",
    workdir: str = ".",
    jsonl: bool = True,
    router: Optional[Any] = None,
    memory: Optional[Any] = None,
) -> dict[str, Any]:
    from agent_graph import build_agent_graph
    from hydra_router import HydraRouter
    from learning_engine import LearningEngine
    from memory_store import EpisodicMemoryStore
    from mutation_engine import MutationEngine
    from schemas import AcceptanceSpec
    from tools_policy import PolicyContext
    from web_engine import WebIntelligenceEngine

    ckpt = CheckpointStore(db_path=db_path)
    sup_cfg = SupervisorConfig(state_dir=supervisor_dir, max_budget_usd=budget_usd, max_wall_seconds=wall_seconds)
    sup = Supervisor(config=sup_cfg)
    mut_engine = MutationEngine(base_dir=workdir)
    learn_engine = LearningEngine(mutation_engine=mut_engine)
    pol_ctx = PolicyContext.from_env(
        workdir=workdir,
        allowed_domains=allow_net,
        allowed_pins=allow_pins,
        allowed_serial_ports=allow_serial,
        confirmed_actions=set(confirm_actions or ()),
    )
    allowed_dom_set = set(pol_ctx.allowed_domains) if pol_ctx.allowed_domains else None
    web = WebIntelligenceEngine(knowledge_store=learn_engine.knowledge, allowed_domains=allowed_dom_set)
    rtr = router or HydraRouter()
    mem = memory or EpisodicMemoryStore()

    if resume_run_id:
        loaded = ckpt.load_checkpoint(resume_run_id)
        if not loaded:
            return {"ok": False, "outcome": "blocked", "exit_code": 2, "error": f"Checkpoint '{resume_run_id}' not found."}
        run_id = resume_run_id
        initial_state: dict[str, Any] = dict(loaded["state"])
        initial_state["run_id"] = run_id
        initial_state["task"] = loaded["task"]
        initial_state["max_iterations"] = int(initial_state.get("max_iterations") or max_iterations)
        if loaded.get("acceptance") and acceptance is None:
            acceptance = AcceptanceSpec.model_validate(loaded["acceptance"])
    else:
        run_id = ckpt.new_run_id()
        initial_state = {
            "run_id": run_id,
            "task": task,
            "memory_context": [],
            "learned_rules": [],
            "web_context": "",
            "source_urls": [],
            "messages_history": [],
            "plan": [],
            "current_step_index": 0,
            "generated_code": "",
            "target_file": None,
            "query": None,
            "url": None,
            "tool_name": None,
            "tool_description": None,
            "tool_args": {},
            "proposed_verifier": None,
            "pending_mutation_id": None,
            "pending_code_sha256": None,
            "action": "",
            "execution_output": "",
            "exit_code": 0,
            "traceback": "",
            "critique": "",
            "iteration_count": 0,
            "max_iterations": max_iterations,
            "status": "init",
            "outcome": "done",
            "confidence": "high",
            "final_response": "",
            "actor_raw": "",
            "started_at": time.monotonic(),
            "elapsed_seconds_offset": 0.0,
            "tokens_used": 0,
            "cost_usd": 0.0,
            "last_actor_provider": None,
            "exclude_next_actor_provider": None,
            "state_history": [],
            "fault_history": [],
            "stagnation_count": 0,
            "escalation_stage": 0,
            "verifier_details": [],
            "halt_reason": "",
        }
        ckpt.create_run(
            run_id=run_id,
            task=task,
            acceptance=acceptance.model_dump() if acceptance else {},
            policy={
                "allowed_domains": list(pol_ctx.allowed_domains),
                "allowed_pins": list(pol_ctx.allowed_pins),
                "allowed_serial_ports": list(pol_ctx.allowed_serial_ports),
            },
            budgets={"budget_usd": budget_usd, "wall_seconds": wall_seconds, "max_iterations": max_iterations},
            initial_state=dict(initial_state),
        )

    started_wall = time.time()

    async def emit(event_type: str, content: str) -> None:
        ckpt.append_log(run_id, event_type, content)
        _emit_jsonl(event_type, content, run_id, jsonl=jsonl)

    def _hb(st: dict[str, Any]) -> None:
        write_heartbeat(
            state_dir=supervisor_dir,
            run_id=run_id,
            cost_usd=float(st.get("cost_usd", 0.0)),
            tokens_used=int(st.get("tokens_used", 0)),
        )

    def _kill_check() -> Optional[str]:
        return sup.check_triggers(started_wall)

    compiled = build_agent_graph(
        router=rtr,
        memory=mem,
        emit=emit,
        web_engine=web,
        mutation_engine=mut_engine,
        learning_engine=learn_engine,
        acceptance=acceptance,
        policy_context=pol_ctx,
        checkpoint_store=ckpt,
        run_id=run_id,
        budget_usd=budget_usd,
        loop_deadline_override=wall_seconds,
        heartbeat_fn=_hb,
        kill_check_fn=_kill_check,
    )

    try:
        final_state = await compiled.ainvoke(initial_state)
        final_status = str(final_state.get("status", ""))
        if final_status in ("verified", "approved"):
            outcome = "done"
        elif final_status in ("budget_halted", "killed") or final_state.get("outcome") == "killed":
            outcome = "killed"
        elif final_state.get("outcome") in ("done", "blocked", "killed") and final_status not in ("halted", "rejected"):
            outcome = str(final_state.get("outcome"))
        else:
            outcome = "blocked"
        kill_reason = str(final_state.get("halt_reason", ""))
        confidence = str(final_state.get("confidence", "high"))
    except Exception as exc:
        err_text = str(exc)
        if "HYDRA_EXHAUSTED" in err_text:
            rtr.queue.enqueue(task, err_text)
        final_state = dict(initial_state)
        outcome = "blocked"
        confidence = "low"
        kill_reason = err_text

    exit_code = ckpt.finish_run(
        run_id=run_id,
        outcome=outcome,
        confidence=confidence,
        kill_reason=kill_reason,
        state=dict(final_state),
    )
    summary = {
        "run_id": run_id,
        "outcome": outcome,
        "confidence": confidence,
        "exit_code": exit_code,
        "iterations": int(final_state.get("iteration_count", 0)),
        "tokens_used": int(final_state.get("tokens_used", 0)),
        "cost_usd": float(final_state.get("cost_usd", 0.0)),
        "halt_reason": kill_reason,
        "final_response": str(final_state.get("final_response", "")),
    }
    _emit_jsonl("summary", json.dumps(summary), run_id, jsonl=jsonl)
    return summary


async def run_daemon(
    poll_interval: float = 2.0,
    max_tasks: int = 0,
    supervisor_dir: str = "data/supervisor",
    db_path: str = "data/ra_one_checkpoints.db",
    jsonl: bool = True,
) -> int:
    router = HydraRouter()
    sup = Supervisor(config=SupervisorConfig(state_dir=supervisor_dir))
    processed = 0
    started = time.time()
    while True:
        write_heartbeat(state_dir=supervisor_dir, run_id="daemon_idle")
        if sup.check_triggers(started) is not None:
            return 4
        pending = router.queue.list_pending(limit=1)
        if pending:
            item = pending[0]
            item_id = int(item["id"])
            res = await execute_task_once(
                task=str(item["task"]),
                db_path=db_path,
                supervisor_dir=supervisor_dir,
                jsonl=jsonl,
                router=router,
            )
            if res["outcome"] == "done":
                router.queue.mark_flushed(item_id)
            else:
                router.queue.record_attempt(item_id, str(res.get("halt_reason") or res["outcome"]))
            processed += 1
            if max_tasks > 0 and processed >= max_tasks:
                return int(res["exit_code"])
        else:
            if max_tasks > 0 and processed >= max_tasks:
                return 0
            await asyncio.sleep(poll_interval)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="raone", description="Ra.One 2.0 Deterministic Autonomous Agent CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute a task to deterministic completion/blocked/killed state")
    run_p.add_argument("task", nargs="?", default="", help="Task prompt or goal")
    run_p.add_argument("--budget", default="0", help="Max USD budget, e.g. 2usd or 0.50")
    run_p.add_argument("--time", default="180s", help="Wall-clock budget, e.g. 30m, 180s")
    run_p.add_argument("--max-iter", type=int, default=5, help="Max actor-verifier iterations")
    run_p.add_argument("--allow-net", action="append", default=[], help="Allowlisted egress domain (repeatable)")
    run_p.add_argument("--allow-pin", action="append", type=int, default=[], help="Allowlisted GPIO pin (repeatable)")
    run_p.add_argument("--allow-serial", action="append", default=[], help="Allowlisted serial port (repeatable)")
    run_p.add_argument("--confirm", action="append", default=[], help="Explicit human confirmation for action")
    run_p.add_argument("--acceptance-file", default="", help="JSON file defining AcceptanceSpec")
    run_p.add_argument("--resume", default="", help="Resume an existing run_id from SQLite checkpoint")
    run_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    run_p.add_argument("--supervisor-dir", default="data/supervisor")
    run_p.add_argument("--workdir", default=".")
    run_p.add_argument("--json", action="store_true", dest="jsonl", help="Emit structured JSON lines")

    daemon_p = sub.add_parser("daemon", help="Run background queue processor with heartbeat")
    daemon_p.add_argument("--poll-interval", type=float, default=2.0)
    daemon_p.add_argument("--max-tasks", type=int, default=0)
    daemon_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    daemon_p.add_argument("--supervisor-dir", default="data/supervisor")
    daemon_p.add_argument("--json", action="store_true", dest="jsonl")

    status_p = sub.add_parser("status", help="Show live checkpoint & supervisor status")
    status_p.add_argument("--run-id", default="")
    status_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    status_p.add_argument("--supervisor-dir", default="data/supervisor")
    status_p.add_argument("--json", action="store_true", dest="jsonl")

    logs_p = sub.add_parser("logs", help="Show logs for a run")
    logs_p.add_argument("--run-id", required=True)
    logs_p.add_argument("--limit", type=int, default=100)
    logs_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    logs_p.add_argument("--json", action="store_true", dest="jsonl")

    kill_p = sub.add_parser("kill", help="Send signed kill command to supervisor")
    kill_p.add_argument("--reason", default="cli_kill")
    kill_p.add_argument("--supervisor-dir", default="data/supervisor")

    reset_p = sub.add_parser("reset", help="Send signed reset command to supervisor and restore last_known_good")
    reset_p.add_argument("--reason", default="cli_reset")
    reset_p.add_argument("--supervisor-dir", default="data/supervisor")
    reset_p.add_argument("--releases-root", default=".raone_releases")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if not args.task and not args.resume:
            parser.error("Provide a task string or --resume RUN_ID.")
        acceptance = None
        if args.acceptance_file:
            from schemas import AcceptanceSpec

            with open(args.acceptance_file, "r", encoding="utf-8") as f:
                acceptance = AcceptanceSpec.model_validate(json.load(f))
        res = asyncio.run(
            execute_task_once(
                task=args.task,
                acceptance=acceptance,
                budget_usd=parse_budget_usd(args.budget),
                wall_seconds=parse_duration_seconds(args.time),
                max_iterations=args.max_iter,
                allow_net=args.allow_net or None,
                allow_pins=args.allow_pin or None,
                allow_serial=args.allow_serial or None,
                confirm_actions=args.confirm or None,
                resume_run_id=args.resume or None,
                db_path=args.db_path,
                supervisor_dir=args.supervisor_dir,
                workdir=args.workdir,
                jsonl=bool(args.jsonl or os.getenv("RA_ONE_JSONL") == "1"),
            )
        )
        return int(res["exit_code"])

    if args.command == "daemon":
        return asyncio.run(
            run_daemon(
                poll_interval=args.poll_interval,
                max_tasks=args.max_tasks,
                supervisor_dir=args.supervisor_dir,
                db_path=args.db_path,
                jsonl=bool(args.jsonl or os.getenv("RA_ONE_JSONL") == "1"),
            )
        )

    if args.command == "status":
        ckpt = CheckpointStore(db_path=args.db_path)
        sup = Supervisor(config=SupervisorConfig(state_dir=args.supervisor_dir))
        payload: dict[str, Any] = {
            "supervisor": sup.read_status(),
            "run": ckpt.load_checkpoint(args.run_id) if args.run_id else None,
            "recent_runs": ckpt.list_runs(limit=10),
        }
        print(json.dumps(payload, indent=None if args.jsonl else 2), flush=True)
        return 0

    if args.command == "logs":
        ckpt = CheckpointStore(db_path=args.db_path)
        logs = ckpt.get_logs(args.run_id, limit=args.limit)
        if args.jsonl:
            for row in logs:
                print(json.dumps(row), flush=True)
        else:
            print(json.dumps(logs, indent=2), flush=True)
        return 0

    if args.command == "kill":
        cmd_path = write_signed_kill_command(state_dir=args.supervisor_dir, reason=args.reason)
        print(json.dumps({"ok": True, "command": "KILL", "path": cmd_path}), flush=True)
        return 0

    if args.command == "reset":
        cmd_path = write_signed_reset_command(state_dir=args.supervisor_dir, reason=args.reason)
        rel_mgr = ReleaseManager(releases_root=args.releases_root)
        rollback_res = rel_mgr.rollback_to_last_known_good(quarantine_tainted=True) if rel_mgr.last_known_good_release() else None
        print(json.dumps({"ok": True, "command": "RESET", "path": cmd_path, "release_rollback": rollback_res}), flush=True)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
