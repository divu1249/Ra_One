import argparse
import asyncio
import contextlib
import json
import os
import re
import sys
import time
from typing import Any, Optional

from audit_log import AuditLogger
from checkpoint_store import CheckpointStore, OUTCOME_EXIT_CODES, canonical_outcome
from env_manager import check_env_status, init_env_file, load_environment
from redaction import install_log_redaction, redact_data
from sandbox import get_sandbox_diagnostics
from security import validate_startup_config
from supervisor import (
    ReleaseManager,
    Supervisor,
    SupervisorConfig,
    SupervisorGuard,
    SupervisorIPCClient,
    compute_tree_sha256,
    create_promotion_approval_token,
    create_signed_reset_payload,
    resolve_supervisor_status,
    write_heartbeat,
    write_signed_kill_command,
    write_signed_reset_command,
)
from version import __version__

RA_ONE_VERSION = __version__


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
    token_budget: Optional[int] = None,
) -> dict[str, Any]:
    from agent_graph import build_agent_graph
    from hydra_router import HydraRouter, RequestLevelError
    from learning_engine import LearningEngine
    from memory_store import EpisodicMemoryStore
    from mutation_engine import MutationEngine
    from schemas import AcceptanceSpec
    from tools_policy import PolicyContext
    from web_engine import WebIntelligenceEngine

    ckpt = CheckpointStore(db_path=db_path)
    sup_cfg = SupervisorConfig(state_dir=supervisor_dir, max_budget_usd=budget_usd, max_wall_seconds=wall_seconds)
    ipc_client = SupervisorIPCClient()
    sup_guard = SupervisorGuard(ipc_client=ipc_client)
    sup = None if ipc_client.configured else Supervisor(config=sup_cfg)
    mut_engine = MutationEngine(base_dir=workdir)
    learn_engine = LearningEngine(mutation_engine=mut_engine)
    parsed_confirmed_calls: list[tuple[str, dict[str, Any]]] = []
    for raw_conf in confirm_actions or ():
        s = str(raw_conf or "").strip()
        if "=" in s:
            act_name, raw_json = s.split("=", 1)
            with contextlib.suppress(json.JSONDecodeError):
                parsed_args = json.loads(raw_json)
                if isinstance(parsed_args, dict):
                    parsed_confirmed_calls.append((act_name.strip(), parsed_args))

    pol_ctx = PolicyContext.from_env(
        workdir=workdir,
        allowed_domains=allow_net,
        allowed_pins=allow_pins,
        allowed_serial_ports=allow_serial,
        confirmed_calls=parsed_confirmed_calls,
    )
    pol_ctx.supervisor_required = sup_guard.required
    pol_ctx.supervisor_check_fn = sup_guard.is_reachable_or_in_grace
    allowed_dom_set = set(pol_ctx.allowed_domains) if pol_ctx.allowed_domains else None
    web = WebIntelligenceEngine(knowledge_store=learn_engine.knowledge, allowed_domains=allowed_dom_set)
    rtr = router or HydraRouter()
    mem = memory or EpisodicMemoryStore()

    if ipc_client.configured:
        allowed_run, deny_reason = sup_guard.check_run_allowed(run_id=resume_run_id or "")
    else:
        assert sup is not None
        sup.check_and_apply_reset()
        latch = sup.is_kill_latched()
        if latch is not None:
            allowed_run = False
            deny_reason = f"supervisor_killed:{latch.get('reason') or 'kill_latched'}"
        else:
            pre_trig = sup.check_triggers(time.time(), idle_without_heartbeat=True)
            if pre_trig is not None:
                allowed_run = False
                deny_reason = f"supervisor_killed:{pre_trig}"
            else:
                allowed_run = True
                deny_reason = ""

    if not allowed_run:
        deny_id = resume_run_id or ckpt.new_run_id()
        is_killed = deny_reason.startswith("supervisor_killed:")
        deny_outcome = "killed" if is_killed else "blocked"
        deny_lifecycle = "KILLED" if is_killed else "BLOCKED"
        _emit_jsonl(
            "error",
            f"[SUPERVISOR {deny_lifecycle}] Run refused (run 'raone reset' to clear): {deny_reason}",
            deny_id,
            jsonl=jsonl,
        )
        deny_summary = {
            "run_id": deny_id,
            "outcome": deny_outcome,
            "canonical_outcome": canonical_outcome(deny_outcome, deny_reason),
            "lifecycle_state": deny_lifecycle,
            "confidence": "low",
            "exit_code": OUTCOME_EXIT_CODES[deny_outcome],
            "iterations": 0,
            "tokens_used": 0,
            "cost_usd": 0.0,
            "halt_reason": deny_reason,
            "final_response": "",
        }
        _emit_jsonl("summary", json.dumps(deny_summary), deny_id, jsonl=jsonl)
        return deny_summary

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
        routed_skill_name: Optional[str] = None
        try:
            from skills_registry import SkillsRegistry

            pack = SkillsRegistry().route_task(task)
            routed_skill_name = pack.name if pack else None
        except Exception:
            routed_skill_name = None
        initial_state = {
            "run_id": run_id,
            "task": task,
            "skill_name": routed_skill_name,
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
            "lifecycle_state": "CREATED",
            "lifecycle_history": [],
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

    eff_token_budget = int(token_budget if token_budget is not None else os.getenv("RA_ONE_TOKEN_BUDGET", "40000"))
    rtr.register_budget_scope(run_id, max_tokens=eff_token_budget, max_usd=budget_usd)
    if ipc_client.configured:
        rtr.set_scope_usage_reporter(
            run_id,
            lambda rid, payload: ipc_client.report_gateway_usage(
                run_id=rid,
                cost_usd=float(payload.get("cost_usd", 0.0)),
                tokens_used=int(payload.get("tokens_used", 0)),
                provider=str(payload.get("provider", "")),
                model=str(payload.get("model", "")),
            ),
        )
    elif sup is not None:
        rtr.set_scope_usage_reporter(
            run_id,
            lambda rid, payload: sup.record_gateway_usage(
                run_id=rid,
                cost_usd=float(payload.get("cost_usd", 0.0)),
                tokens_used=int(payload.get("tokens_used", 0)),
                provider=str(payload.get("provider", "")),
                model=str(payload.get("model", "")),
            ),
        )

    started_wall = time.time()
    hb_seq = {"n": 0}
    hb_interval = min(
        max(0.25, float(os.getenv("RA_ONE_HEARTBEAT_INTERVAL_SECONDS", "5") or "5")),
        max(0.5, sup_cfg.lease_seconds / 3.0),
    )

    async def emit(event_type: str, content: str) -> None:
        ckpt.append_log(run_id, event_type, content)
        _emit_jsonl(event_type, content, run_id, jsonl=jsonl)

    def _hb(st: dict[str, Any]) -> None:
        hb_seq["n"] += 1
        seq_val = max(hb_seq["n"], int(st.get("hb_seq", 0)))
        hb_seq["n"] = seq_val
        step_val = str(st.get("hb_step") or st.get("action") or "running")
        usage = rtr.get_scope_usage(run_id)
        cost_val = max(float(st.get("cost_usd", 0.0)), float(usage.get("cost_usd", 0.0)))
        tok_val = max(int(st.get("tokens_used", 0)), int(usage.get("tokens_used", 0)))
        if ipc_client.configured:
            sup_guard.send_heartbeat(
                run_id=run_id,
                seq=seq_val,
                step=step_val,
                cost_usd=cost_val,
                tokens_used=tok_val,
            )
            return
        write_heartbeat(
            state_dir=supervisor_dir,
            run_id=run_id,
            cost_usd=cost_val,
            tokens_used=tok_val,
            seq=seq_val,
            step=step_val,
        )

    def _kill_check() -> Optional[str]:
        if ipc_client.configured:
            return sup_guard.check_kill_or_unreachable()
        if sup is not None:
            return sup.check_triggers(started_wall)
        return None

    def _cancel_check() -> bool:
        return ckpt.is_cancelled(run_id)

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
        skill_name=initial_state.get("skill_name"),
        budget_usd=budget_usd,
        token_budget_override=eff_token_budget,
        loop_deadline_override=wall_seconds,
        heartbeat_fn=_hb,
        kill_check_fn=_kill_check,
        cancel_check_fn=_cancel_check,
    )

    hb_stop = asyncio.Event()

    async def _bg_heartbeat() -> None:
        while not hb_stop.is_set():
            try:
                await asyncio.wait_for(hb_stop.wait(), timeout=hb_interval)
                break
            except (asyncio.TimeoutError, TimeoutError):
                _hb(initial_state)

    bg_hb_task: Optional[asyncio.Task[None]] = None
    try:
        bg_hb_task = asyncio.create_task(_bg_heartbeat())
        final_state = await compiled.ainvoke(initial_state)
        final_status = str(final_state.get("status", ""))
        lifecycle = str(final_state.get("lifecycle_state") or "")
        if final_status == "cancelled" or lifecycle == "CANCELLED":
            outcome = "cancelled"
            lifecycle = "CANCELLED"
        elif final_status in ("verified", "approved"):
            outcome = "done"
            lifecycle = "COMPLETED"
        elif final_status in ("budget_halted", "killed") or final_state.get("outcome") == "killed":
            outcome = "killed"
            lifecycle = "KILLED"
        elif final_state.get("outcome") in ("done", "blocked", "killed", "cancelled", "failed") and final_status not in ("halted", "rejected"):
            outcome = str(final_state.get("outcome"))
        else:
            outcome = "blocked"
            lifecycle = lifecycle or "BLOCKED"
        kill_reason = str(final_state.get("halt_reason", ""))
        confidence = str(final_state.get("confidence", "high"))
    except RequestLevelError as exc:
        final_state = dict(initial_state)
        outcome = "blocked"
        lifecycle = "BLOCKED"
        confidence = "low"
        kill_reason = f"RequestLevelError: {exc}"
    except Exception as exc:
        err_text = str(exc)
        if "HYDRA_EXHAUSTED" in err_text:
            rtr.queue.enqueue(task, err_text)
        final_state = dict(initial_state)
        outcome = "failed"
        lifecycle = "FAILED"
        confidence = "low"
        kill_reason = err_text
    finally:
        hb_stop.set()
        if bg_hb_task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await bg_hb_task

    exit_code = ckpt.finish_run(
        run_id=run_id,
        outcome=outcome,
        confidence=confidence,
        kill_reason=kill_reason,
        state=dict(final_state),
        lifecycle_state=lifecycle,
    )
    summary = {
        "run_id": run_id,
        "outcome": outcome,
        "canonical_outcome": canonical_outcome(outcome, kill_reason),
        "lifecycle_state": lifecycle,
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
    ipc_client = SupervisorIPCClient()
    sup_guard = SupervisorGuard(ipc_client=ipc_client)
    sup = None if ipc_client.configured else Supervisor(config=SupervisorConfig(state_dir=supervisor_dir))
    processed = 0
    started = time.time()
    daemon_seq = 0
    while True:
        if ipc_client.configured:
            allowed_run, _ = sup_guard.check_run_allowed("daemon_idle")
            if not allowed_run:
                return 4
            daemon_seq += 1
            sup_guard.send_heartbeat(run_id="daemon_idle", seq=daemon_seq, step="idle")
            if sup_guard.check_kill_or_unreachable() is not None:
                return 4
        else:
            assert sup is not None
            sup.check_and_apply_reset()
            if sup.is_kill_latched() is not None:
                return 4
            if sup.check_triggers(started, idle_without_heartbeat=True) is not None:
                return 4
            write_heartbeat(state_dir=supervisor_dir, run_id="daemon_idle")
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
    parser.add_argument("--version", action="version", version=f"raone {__version__}")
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

    init_p = sub.add_parser("init", help="Initialize workspace directories and SQLite stores")
    init_p.add_argument("--workdir", default=".")
    init_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    init_p.add_argument("--supervisor-dir", default="data/supervisor")
    init_p.add_argument("--memory-db", default="data/ra_one_episodic_memory.db")
    init_p.add_argument("--json", action="store_true", dest="jsonl")

    prov_p = sub.add_parser("providers", help="Show configured LLM providers, health, and metrics")
    prov_p.add_argument("--json", action="store_true", dest="jsonl")

    mem_p = sub.add_parser("memory", help="Inspect or query episodic memory and knowledge store")
    mem_p.add_argument("--query", default="")
    mem_p.add_argument("--limit", type=int, default=20)
    mem_p.add_argument("--memory-db", default="data/ra_one_episodic_memory.db")
    mem_p.add_argument("--knowledge-path", default="data/knowledge_store.json")
    mem_p.add_argument("--json", action="store_true", dest="jsonl")

    tasks_p = sub.add_parser("tasks", help="List tracked autonomous runs and lifecycle states")
    tasks_p.add_argument("--outcome", default="")
    tasks_p.add_argument("--limit", type=int, default=25)
    tasks_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    tasks_p.add_argument("--json", action="store_true", dest="jsonl")

    stop_p = sub.add_parser("stop", help="Request graceful cancellation of an active run_id (exit code 5)")
    stop_p.add_argument("run_id", help="Run ID to cancel")
    stop_p.add_argument("--reason", default="cli_stop")
    stop_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    stop_p.add_argument("--json", action="store_true", dest="jsonl")

    doc_p = sub.add_parser("doctor", help="Run configuration, security, sandbox, hardware profile, and provider readiness checks")
    doc_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    doc_p.add_argument("--supervisor-dir", default="data/supervisor")
    doc_p.add_argument("--workdir", default=".")
    doc_p.add_argument("--strict", action="store_true", help="Exit 6 if any config warning or zero providers")
    doc_p.add_argument("--json", action="store_true", dest="jsonl")

    ver_p = sub.add_parser("version", help="Show Ra.One CLI version")
    ver_p.add_argument("--json", action="store_true", dest="jsonl")

    env_p = sub.add_parser("env", help="Initialize or inspect environment configuration without leaking secrets")
    env_sub = env_p.add_subparsers(dest="env_command", required=True)
    env_init_p = env_sub.add_parser("init", help="Create a mode-0600 .env template with empty placeholder values")
    env_init_p.add_argument("--path", default="", help="Optional target env file path (defaults to repo .env)")
    env_init_p.add_argument("--overwrite", action="store_true", help="Overwrite existing file if present")
    env_init_p.add_argument("--json", action="store_true", dest="jsonl")

    env_chk_p = env_sub.add_parser("check", help="Validate env completeness and format (exit 0/2/3; never prints secrets)")
    env_chk_p.add_argument("--env-file", default="", help="Optional explicit env file path")
    env_chk_p.add_argument("--json", action="store_true", dest="jsonl")

    ws_p = sub.add_parser("workspace", help="Authorize or list agent-writable workspace directories")
    ws_sub = ws_p.add_subparsers(dest="workspace_command", required=True)
    ws_add_p = ws_sub.add_parser("add", help="Authorize a workspace directory")
    ws_add_p.add_argument("path", help="Directory path to authorize")
    ws_add_p.add_argument("--label", default="", help="Optional label")
    ws_add_p.add_argument("--json", action="store_true", dest="jsonl")
    ws_list_p = ws_sub.add_parser("list", help="List authorized workspaces")
    ws_list_p.add_argument("--json", action="store_true", dest="jsonl")

    undo_p = sub.add_parser("undo", help="Revert reversible file mutations recorded in undo journal")
    undo_p.add_argument("--count", type=int, default=1, help="Number of recent mutations to undo")
    undo_p.add_argument("--entry-id", default="", help="Specific journal entry ID to undo")
    undo_p.add_argument("--workdir", default=".")
    undo_p.add_argument("--json", action="store_true", dest="jsonl")

    audit_p = sub.add_parser("audit", help="Verify hash-chained audit log integrity or summarize events")
    audit_sub = audit_p.add_subparsers(dest="audit_command", required=True)
    audit_v = audit_sub.add_parser("verify", help="Verify SHA-256 hash chain on audit_log.jsonl")
    audit_v.add_argument("--path", default="data/audit_log.jsonl")
    audit_v.add_argument("--supervisor-dir", default="data/supervisor")
    audit_v.add_argument("--require-anchor", action="store_true", help="Require external supervisor anchor match")
    audit_v.add_argument("--json", action="store_true", dest="jsonl")
    audit_s = audit_sub.add_parser("summary", help="Summarize recent audit log events, providers, and costs")
    audit_s.add_argument("--path", default="data/audit_log.jsonl")
    audit_s.add_argument("--limit", type=int, default=500)
    audit_s.add_argument("--json", action="store_true", dest="jsonl")

    skills_p = sub.add_parser("skills", help="List, route, or evaluate modular domain skill packs")
    skills_sub = skills_p.add_subparsers(dest="skills_command", required=True)
    skills_list_p = skills_sub.add_parser("list", help="List and validate installed skill packs")
    skills_list_p.add_argument("--skills-root", default="")
    skills_list_p.add_argument("--json", action="store_true", dest="jsonl")
    skills_eval_p = skills_sub.add_parser("eval", help="Run pack evaluation suite across skill packs")
    skills_eval_p.add_argument("--skill", default="")
    skills_eval_p.add_argument("--skills-root", default="")
    skills_eval_p.add_argument("--json", action="store_true", dest="jsonl")

    org_p = sub.add_parser("organize", help="Preview or apply safe undo-journaled directory organization")
    org_p.add_argument("target_dir", help="Directory to organize")
    org_p.add_argument("--apply", action="store_true", help="Apply planned moves (default is dry-run preview)")
    org_p.add_argument("--confirm-organize", action="store_true", help="Explicit confirmation required to apply moves")
    org_p.add_argument("--workdir", default=".")
    org_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    org_p.add_argument("--json", action="store_true", dest="jsonl")

    op_p = sub.add_parser("operator", help="Start local headless operator REPL, one-shot command, or Unix socket daemon")
    op_p.add_argument("--once", default="", help="Execute one operator command and exit")
    op_p.add_argument("--socket", default="", help="Listen on Unix domain socket path")
    op_p.add_argument("--workdir", default=".")
    op_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    op_p.add_argument("--supervisor-dir", default="data/supervisor")
    op_p.add_argument("--json", action="store_true", dest="jsonl")

    media_p = sub.add_parser("media", help="Inspect multimodal/geospatial/tabular artifacts inside workspace")
    media_sub = media_p.add_subparsers(dest="media_command", required=True)
    media_ins = media_sub.add_parser("inspect", help="Inspect text, CSV, JSON, GeoJSON, SQLite, WAV, image, or PDF")
    media_ins.add_argument("path", help="File path inside workdir")
    media_ins.add_argument("--workdir", default=".")
    media_ins.add_argument("--rows", type=int, default=5)
    media_ins.add_argument("--json", action="store_true", dest="jsonl")

    heal_p = sub.add_parser("heal", help="Inspect provider/audit health and apply bounded transient self-healing")
    heal_p.add_argument("--force-clear", action="store_true", help="Force clear active provider cooldowns")
    heal_p.add_argument("--workdir", default=".")
    heal_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    heal_p.add_argument("--json", action="store_true", dest="jsonl")

    sec_p = sub.add_parser("security-scan", help="Run authorized defensive workspace security hygiene audit")
    sec_p.add_argument("--path", default=".", help="Workspace directory to scan")
    sec_p.add_argument("--check-request", default="", help="Optional request text to screen against defensive policy")
    sec_p.add_argument("--target-host", default="", help="Optional target host/URL to verify against security_scope.toml")
    sec_p.add_argument("--confirm-scan", action="store_true", help="Explicit T3 confirmation for target-host / scoped scan")
    sec_p.add_argument("--db-path", default="data/ra_one_checkpoints.db")
    sec_p.add_argument("--json", action="store_true", dest="jsonl")

    apr_p = sub.add_parser(
        "approve-promotion",
        help="Mint an HMAC-signed, expiring, single-use operator approval token for a staged Tier-B mutation",
    )
    apr_p.add_argument("mutation_id", help="Staged candidate mutation_id (e.g. cand_...)")
    apr_p.add_argument("--candidates-dir", default="", help="Candidates root directory (defaults to RA_ONE_CANDIDATES_DIR or .raone_releases)")
    apr_p.add_argument("--target-file", default="", help="Target file relative path (auto-detected from ledger if omitted)")
    apr_p.add_argument("--candidate-sha256", default="", help="Optional explicit 64-hex candidate tree SHA-256")
    apr_p.add_argument("--ledger-path", default="data/mutation_ledger.json")
    apr_p.add_argument("--ttl", type=int, default=300, help="Token TTL in seconds (1..3600)")
    apr_p.add_argument("--json", action="store_true", dest="jsonl")

    return parser


def _print_output(payload: dict[str, Any], jsonl: bool) -> None:
    safe_payload = redact_data(payload)
    print(json.dumps(safe_payload, indent=None if jsonl else 2), flush=True)


def run_doctor(
    db_path: str = "data/ra_one_checkpoints.db",
    supervisor_dir: str = "data/supervisor",
    workdir: str = ".",
) -> dict[str, Any]:
    from hydra_router import HydraRouter
    from profiles import get_active_profile, probe_hardware, profile_to_dict, recommend_profile

    warnings = validate_startup_config()
    sandbox_diag = get_sandbox_diagnostics()
    router = HydraRouter()
    provider_statuses = [p.model_dump() for p in router.get_provider_statuses()]
    configured_providers = [p["name"] for p in provider_statuses if p.get("configured")]
    hw = probe_hardware(workdir=workdir, probe_local_ollama=False)
    rec_profile = recommend_profile(hw)
    active_profile = get_active_profile(hw)

    db_ok = True
    db_err = ""
    try:
        ckpt = CheckpointStore(db_path=db_path)
        _ = ckpt.active_count()
    except Exception as exc:
        db_ok = False
        db_err = str(exc)

    ipc_client = SupervisorIPCClient()
    sup_ipc_configured = ipc_client.configured
    if sup_ipc_configured:
        _, sup_status = resolve_supervisor_status(ipc_client)
    else:
        sup = Supervisor(config=SupervisorConfig(state_dir=supervisor_dir, require_secret=False))
        sup_status = sup.read_status()
    sup_secret_configured = bool(
        os.getenv("RA_ONE_SUPERVISOR_SECRET", "").strip() or os.getenv("RA_ONE_APPROVAL_SECRET", "").strip()
    )
    if os.getenv("RA_ONE_SUPERVISOR_REQUIRED", "true").strip().lower() == "true" and not (
        sup_secret_configured or sup_ipc_configured
    ):
        warnings.append("RA_ONE_SUPERVISOR_REQUIRED=true requires RA_ONE_SUPERVISOR_SECRET or RA_ONE_SUPERVISOR_SOCKET.")

    if not configured_providers:
        warnings.append("No Tier 0/1 LLM providers are configured.")

    healthy = db_ok and not warnings and bool(configured_providers)
    return {
        "healthy": healthy,
        "version": __version__,
        "warnings": warnings,
        "sandbox": sandbox_diag,
        "hardware": hw.to_dict(),
        "recommended_profile": profile_to_dict(rec_profile),
        "active_profile": profile_to_dict(active_profile),
        "database": {"ok": db_ok, "db_path": db_path, "error": db_err},
        "supervisor": {
            "state_dir": supervisor_dir,
            "persistent_secret_configured": sup_secret_configured,
            "ipc_socket_configured": sup_ipc_configured,
            "reachable": bool(sup_status.get("reachable", not sup_ipc_configured)),
            "sentinel_present": bool(sup_status.get("sentinel_present")),
        },
        "providers": {
            "configured": configured_providers,
            "count": len(configured_providers),
        },
    }


def main(argv: Optional[list[str]] = None) -> int:
    load_environment()
    install_log_redaction()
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
        ipc_client = SupervisorIPCClient()
        if ipc_client.configured:
            _, sup_status = resolve_supervisor_status(ipc_client)
        else:
            sup = Supervisor(config=SupervisorConfig(state_dir=args.supervisor_dir, require_secret=False))
            sup_status = sup.read_status()
        audit_path = os.path.join(os.path.dirname(os.path.abspath(args.db_path)), "audit_log.jsonl")
        audit_sum = AuditLogger(audit_path).summarize()
        payload: dict[str, Any] = {
            "version": __version__,
            "supervisor": sup_status,
            "run": ckpt.load_checkpoint(args.run_id) if args.run_id else None,
            "recent_runs": ckpt.list_runs(limit=10),
            "audit_summary": audit_sum,
        }
        _print_output(payload, bool(args.jsonl))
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
        ipc_client = SupervisorIPCClient()
        ipc_res: Optional[dict[str, Any]] = None
        local_res: Optional[dict[str, Any]] = None
        cmd_path = ""
        if ipc_client.configured:
            reset_payload = create_signed_reset_payload(reason=args.reason)
            ipc_res = ipc_client.reset_signed(reset_payload)
            if ipc_res.get("reachable") is False:
                cmd_path = write_signed_reset_command(state_dir=args.supervisor_dir, reason=args.reason)
                sup = Supervisor(config=SupervisorConfig(state_dir=args.supervisor_dir, require_secret=False))
                local_res = sup.check_and_apply_reset()
        else:
            cmd_path = write_signed_reset_command(state_dir=args.supervisor_dir, reason=args.reason)
            with open(cmd_path, "r", encoding="utf-8") as fh:
                reset_payload = json.load(fh)
            sup = Supervisor(config=SupervisorConfig(state_dir=args.supervisor_dir, require_secret=False))
            local_res = sup.apply_reset_payload(reset_payload)
        rel_mgr = ReleaseManager(releases_root=args.releases_root)
        rollback_res = rel_mgr.rollback_to_last_known_good(quarantine_tainted=True) if rel_mgr.last_known_good_release() else None
        ok_reset = bool(ipc_res.get("ok")) if (ipc_res is not None and ipc_res.get("reachable") is not False) else bool((local_res or {}).get("ok", True))
        print(
            json.dumps(
                {
                    "ok": ok_reset,
                    "command": "RESET",
                    "path": cmd_path,
                    "ipc_reset": ipc_res,
                    "local_reset": local_res,
                    "release_rollback": rollback_res,
                }
            ),
            flush=True,
        )
        return 0 if ok_reset else 1

    if args.command == "approve-promotion":
        mid = str(args.mutation_id or "").strip()
        if not mid or "/" in mid or "\\" in mid or ".." in mid:
            _print_output({"ok": False, "error": "Invalid mutation_id"}, bool(args.jsonl))
            return 1
        eff_cands = (
            args.candidates_dir
            or os.getenv("RA_ONE_CANDIDATES_DIR", "").strip()
            or ".raone_releases"
        )
        cand_root_real = os.path.realpath(os.path.abspath(eff_cands))
        cand_dir = os.path.realpath(os.path.join(cand_root_real, mid))
        if os.path.commonpath([cand_root_real, cand_dir]) != cand_root_real:
            _print_output({"ok": False, "error": "Candidate directory escapes candidates_dir"}, bool(args.jsonl))
            return 1

        target_file = str(args.target_file or "").strip()
        cand_sha = str(args.candidate_sha256 or "").strip().lower()
        if (not target_file or not cand_sha) and os.path.isfile(args.ledger_path):
            try:
                rows = json.loads(open(args.ledger_path, "r", encoding="utf-8").read())
                if isinstance(rows, list):
                    for row in reversed(rows):
                        if isinstance(row, dict) and str(row.get("mutation_id") or "") == mid:
                            if not target_file:
                                target_file = str(row.get("target_file") or "")
                            if not cand_sha and os.path.isdir(cand_dir):
                                cand_sha = compute_tree_sha256(cand_dir)
                            elif not cand_sha:
                                cand_sha = str(row.get("candidate_sha256") or "")
                            break
            except Exception as exc:
                _print_output({"ok": False, "error": f"Failed reading mutation ledger: {exc}"}, bool(args.jsonl))
                return 1

        if not cand_sha and os.path.isdir(cand_dir):
            cand_sha = compute_tree_sha256(cand_dir)
        if not target_file or not cand_sha:
            _print_output(
                {
                    "ok": False,
                    "error": "Could not resolve target_file or candidate_sha256; pass --target-file and --candidates-dir.",
                },
                bool(args.jsonl),
            )
            return 1

        ttl = max(1, min(3600, int(args.ttl)))
        try:
            tok_res = create_promotion_approval_token(
                mutation_id=mid,
                target_file=target_file,
                candidate_sha256=cand_sha,
                ttl_seconds=ttl,
            )
        except Exception as exc:
            _print_output({"ok": False, "error": str(exc)}, bool(args.jsonl))
            return 1

        if args.jsonl:
            print(json.dumps(tok_res), flush=True)
        else:
            print(tok_res["approval_token"], flush=True)
        return 0

    if args.command == "init":
        from learning_engine import KnowledgeStore
        from memory_store import EpisodicMemoryStore

        dirs = [
            args.supervisor_dir,
            os.path.join(args.workdir, "tools", "learned"),
            os.path.join(args.workdir, "strategies"),
            os.path.join(args.workdir, "prompts"),
            os.path.join(args.workdir, ".raone_snapshots"),
            os.path.join(args.workdir, ".raone_releases"),
        ]
        for d in dirs:
            os.makedirs(d, exist_ok=True)
        CheckpointStore(db_path=args.db_path)
        EpisodicMemoryStore(sqlite_path=args.memory_db)
        KnowledgeStore(store_path=os.path.join(os.path.dirname(os.path.abspath(args.db_path)), "knowledge_store.json"))
        Supervisor(config=SupervisorConfig(state_dir=args.supervisor_dir, require_secret=False))
        _print_output({"ok": True, "directories": dirs, "db_path": args.db_path, "memory_db": args.memory_db}, bool(args.jsonl))
        return 0

    if args.command == "providers":
        from hydra_router import HydraRouter

        router = HydraRouter()
        payload = {
            "active_tier": router.current_tier(),
            "active_provider": router.active_provider,
            "providers": [p.model_dump() for p in router.get_provider_statuses()],
            "metrics": router.get_metrics_summary(),
        }
        _print_output(payload, bool(args.jsonl))
        return 0

    if args.command == "memory":
        from learning_engine import KnowledgeStore
        from memory_store import EpisodicMemoryStore

        mem = EpisodicMemoryStore(sqlite_path=args.memory_db)
        ks = KnowledgeStore(store_path=args.knowledge_path)
        if args.query:
            episodes = mem.recall(args.query, top_k=max(1, args.limit))
            rules = ks.recall_rules(args.query, top_k=max(1, args.limit), include_quarantined=False)
        else:
            episodes = mem.list_episodes(limit=max(1, args.limit))
            rules = ks.list_all()
        _print_output({"status": mem.status(), "episodes": episodes, "knowledge": rules}, bool(args.jsonl))
        return 0

    if args.command == "tasks":
        ckpt = CheckpointStore(db_path=args.db_path)
        runs = ckpt.list_runs(limit=max(1, args.limit), outcome_filter=args.outcome or None)
        _print_output({"count": len(runs), "runs": runs}, bool(args.jsonl))
        return 0

    if args.command == "stop":
        ckpt = CheckpointStore(db_path=args.db_path)
        found = ckpt.request_cancel(args.run_id, reason=args.reason)
        _print_output({"ok": found, "run_id": args.run_id, "cancelled": found}, bool(args.jsonl))
        return 0 if found else 1

    if args.command == "doctor":
        report = run_doctor(db_path=args.db_path, supervisor_dir=args.supervisor_dir, workdir=args.workdir)
        _print_output(report, bool(args.jsonl))
        if args.strict and not report["healthy"]:
            return OUTCOME_EXIT_CODES["config_error"]
        return 0

    if args.command == "version":
        _print_output(
            {"name": "raone", "version": __version__, "python": sys.version.split()[0]},
            bool(args.jsonl),
        )
        return 0

    if args.command == "env":
        if args.env_command == "init":
            res = init_env_file(target_path=args.path or None, overwrite=bool(args.overwrite))
            _print_output(res, bool(args.jsonl))
            return 0
        if args.env_command == "check":
            res = check_env_status(env_file=args.env_file or None)
            _print_output(res, bool(args.jsonl))
            return int(res.get("exit_code", 3))

    if args.command == "workspace":
        from workspace_manager import WorkspaceManager

        wm = WorkspaceManager()
        if args.workspace_command == "add":
            res = wm.add_workspace(args.path, label=args.label)
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("ok") else 1
        if args.workspace_command == "list":
            _print_output({"ok": True, "workspaces": wm.list_workspaces()}, bool(args.jsonl))
            return 0

    if args.command == "undo":
        from workspace_manager import WorkspaceManager

        wm = WorkspaceManager(
            config_path=os.path.join(args.workdir, "data", "workspaces.json"),
            journal_path=os.path.join(args.workdir, "data", "undo_journal.jsonl"),
            trash_dir=os.path.join(args.workdir, "data", "undo_snapshots"),
        )
        res = wm.undo(count=args.count, entry_id=args.entry_id or None)
        _print_output(res, bool(args.jsonl))
        return 0 if res.get("ok") else 1

    if args.command == "audit":
        auditor = AuditLogger(args.path)
        if args.audit_command == "verify":
            ipc_client = SupervisorIPCClient()
            res = auditor.verify_chain(
                ipc_client=ipc_client if ipc_client.configured else None,
                supervisor_state_dir=args.supervisor_dir or None,
                require_anchor=True if args.require_anchor else None,
            )
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("ok") else 1
        if args.audit_command == "summary":
            res = auditor.summarize(limit=args.limit)
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("chain_valid") else 1

    if args.command == "skills":
        from skills_registry import SkillsRegistry

        reg = SkillsRegistry(skills_root=args.skills_root or None)
        if args.skills_command == "list":
            res = reg.validate_all()
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("ok") else 1
        if args.skills_command == "eval":
            res = reg.evaluate_packs(skill_name=args.skill or None)
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("ok") else 1

    if args.command == "organize":
        from skills_registry import FilesOrganizerEngine
        from workspace_manager import WorkspaceManager

        audit_path = os.path.join(os.path.dirname(os.path.abspath(args.db_path)), "audit_log.jsonl")
        wm = WorkspaceManager(
            config_path=os.path.join(args.workdir, "data", "workspaces.json"),
            journal_path=os.path.join(args.workdir, "data", "undo_journal.jsonl"),
            trash_dir=os.path.join(args.workdir, "data", "undo_snapshots"),
        )
        eng = FilesOrganizerEngine(workspace_manager=wm, audit_logger=AuditLogger(audit_path))
        plan = eng.preview_plan(args.target_dir)
        if not args.apply:
            _print_output(plan, bool(args.jsonl))
            return 0 if plan.get("ok") else 1
        res = eng.apply_plan(plan, confirmed=bool(args.confirm_organize))
        _print_output(res, bool(args.jsonl))
        return 0 if res.get("ok") else 2

    if args.command == "operator":
        from operator_service import OperatorService

        svc = OperatorService(workdir=args.workdir, db_path=args.db_path, supervisor_dir=args.supervisor_dir)
        if args.once:
            res = svc.handle_command(args.once)
            _print_output(res, bool(args.jsonl))
            return 0 if res.get("ok") else 1
        if args.socket:
            svc.serve_unix_socket(args.socket)
            return 0
        return svc.run_repl()

    if args.command == "media":
        from media import MediaEngine

        eng = MediaEngine(workdir=args.workdir)
        if args.media_command == "inspect":
            try:
                res = eng.inspect_file(args.path, preview_rows=args.rows)
                _print_output(res, bool(args.jsonl))
                return 0 if res.get("ok") else 1
            except Exception as exc:
                _print_output({"ok": False, "error": str(exc)}, bool(args.jsonl))
                return 1

    if args.command == "heal":
        from hydra_router import HydraRouter
        from mutation_engine import MutationEngine
        from self_healing import SelfHealingEngine

        audit_path = os.path.join(os.path.dirname(os.path.abspath(args.db_path)), "audit_log.jsonl")
        router = HydraRouter()
        eng = SelfHealingEngine(
            router=router,
            mutation_engine=MutationEngine(base_dir=args.workdir),
            audit_logger=AuditLogger(audit_path),
        )
        sig = eng.inspect_health()
        remed = eng.heal_transient_providers(force_clear_cooldowns=bool(args.force_clear))
        _print_output(
            {
                "ok": True,
                "health": {
                    "error_rate": sig.error_rate,
                    "avg_latency_ms": sig.avg_latency_ms,
                    "degraded_providers": sig.degraded_providers,
                    "auth_disabled_providers": sig.auth_disabled_providers,
                    "cooling_providers": sig.cooling_providers,
                    "audit_chain_valid": sig.audit_chain_valid,
                    "remediations_recommended": sig.remediations_recommended,
                },
                "remediation": remed,
            },
            bool(args.jsonl),
        )
        return 0

    if args.command == "security-scan":
        from security_pack import SecurityDefensivePack

        audit_path = os.path.join(os.path.dirname(os.path.abspath(args.db_path)), "audit_log.jsonl")
        pack = SecurityDefensivePack(audit_logger=AuditLogger(audit_path))
        res = pack.run_defensive_audit(
            args.path,
            request_text=args.check_request,
            target_host=args.target_host or None,
            confirmed=bool(args.confirm_scan),
            require_t3_confirmation=bool(args.target_host),
        )
        _print_output(res, bool(args.jsonl))
        if res.get("blocked"):
            return 2
        return 0 if res.get("ok") else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
