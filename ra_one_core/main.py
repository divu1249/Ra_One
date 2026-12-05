import asyncio
import json
import logging
import os
import time
from typing import AsyncGenerator, Any, Optional, Union

from env_manager import load_environment
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask

from agent_graph import AgentState, build_agent_graph
from audit_log import AuditLogger
from checkpoint_store import CheckpointStore
from hydra_router import HydraRouter, RequestLevelError
from learning_engine import LearningEngine
from memory_store import EpisodicMemoryStore
from mutation_engine import LedgerCorruptError, MutationEngine
from providers import OfflineQueueWorker
from redaction import install_log_redaction
from sandbox import get_sandbox_diagnostics
from schemas import ChatRequest, HealthResponse
from security import (
    ConcurrencyLimiter,
    InMemoryRateLimiter,
    disable_process_dumpable,
    minimal_health_payload,
    parse_allowed_origins,
    parse_positive_int,
    resolve_bind_host,
    resolve_bind_port,
    resolve_client_ip,
    validate_startup_config,
    verify_bearer_token,
)
from supervisor import SupervisorGuard, SupervisorIPCClient, resolve_supervisor_status
from tools_policy import PolicyContext, PolicyEngine, ToolRegistry
from version import __version__
from web_engine import WebIntelligenceEngine

logger = logging.getLogger("ra_one.main")


load_environment()
install_log_redaction()

START_TIME = time.time()


def _get_api_token() -> str:
    return os.getenv("RA_ONE_API_TOKEN", "").strip()


def _is_trust_proxy_enabled() -> bool:
    return os.getenv("RA_ONE_TRUST_PROXY", "false").strip().lower() == "true"


def format_sse(event_type: str, content: str) -> str:
    payload = json.dumps({"type": event_type, "content": content})
    return f"data: {payload}\n\n"


def _make_initial_agent_state(
    message: str,
    max_iterations: int,
    target_file: Optional[str],
    run_id: str = "",
) -> AgentState:
    return {
        "run_id": run_id,
        "task": message,
        "memory_context": [],
        "learned_rules": [],
        "web_context": "",
        "source_urls": [],
        "messages_history": [],
        "plan": [],
        "current_step_index": 0,
        "generated_code": "",
        "target_file": target_file,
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


def create_app() -> FastAPI:
    disable_process_dumpable()
    allowed_origins = parse_allowed_origins(os.getenv("RA_ONE_ALLOWED_ORIGINS"))
    rate_limit_requests = parse_positive_int(os.getenv("RA_ONE_RATE_LIMIT_REQUESTS"), default=60, minimum=1, maximum=10000)
    rate_limit_window = float(parse_positive_int(os.getenv("RA_ONE_RATE_LIMIT_WINDOW_SECONDS"), default=60, minimum=1, maximum=3600))
    max_concurrent_chats = parse_positive_int(os.getenv("RA_ONE_MAX_CONCURRENT_CHATS"), default=4, minimum=1, maximum=128)

    rate_limiter = InMemoryRateLimiter(max_requests=rate_limit_requests, window_seconds=rate_limit_window)
    chat_limiter = ConcurrencyLimiter(max_concurrent=max_concurrent_chats)

    application = FastAPI(title="Ra.One 2.0 Autonomous Core", version=__version__)

    if allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    router = HydraRouter()
    memory_store = EpisodicMemoryStore()
    mutation_engine = MutationEngine()
    learning_engine = LearningEngine(mutation_engine=mutation_engine)
    web_engine = WebIntelligenceEngine(knowledge_store=learning_engine.knowledge)
    checkpoint_store = CheckpointStore()
    tool_registry = ToolRegistry()
    policy_engine = PolicyEngine(registry=tool_registry)
    supervisor_ipc = SupervisorIPCClient()
    audit_logger = AuditLogger(ipc_client=supervisor_ipc if supervisor_ipc.configured else None)

    config_warnings = validate_startup_config()
    for warning_msg in config_warnings:
        logger.warning("Startup security/config check: %s", warning_msg)

    application.state.router = router
    application.state.memory_store = memory_store
    application.state.mutation_engine = mutation_engine
    application.state.learning_engine = learning_engine
    application.state.web_engine = web_engine
    application.state.checkpoint_store = checkpoint_store
    application.state.policy_engine = policy_engine
    application.state.supervisor_ipc = supervisor_ipc
    application.state.audit_logger = audit_logger
    application.state.rate_limiter = rate_limiter
    application.state.chat_limiter = chat_limiter
    application.state.config_warnings = config_warnings

    def _emit_security_audit(
        event_type: str,
        actor: str,
        action_name: str,
        details: dict[str, Any],
        outcome: str = "ok",
    ) -> None:
        try:
            audit_logger.append(
                event_type=event_type,
                actor=actor,
                action=action_name,
                details=details,
                outcome=outcome,
            )
        except Exception as exc:
            logger.debug("Security audit append failed: %s", exc)

    async def enforce_rate_limit(request: Request) -> None:
        client_ip = resolve_client_ip(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            trust_proxy=_is_trust_proxy_enabled(),
        )
        allowed, retry_after = rate_limiter.check(client_ip)
        if not allowed:
            await asyncio.to_thread(
                _emit_security_audit,
                "auth",
                "api_rate_limiter",
                str(request.url.path),
                {"client_ip": client_ip, "retry_after": retry_after},
                "rate_limited",
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
                headers={"Retry-After": str(retry_after)},
            )

    async def require_auth(
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ) -> None:
        await enforce_rate_limit(request)
        if not verify_bearer_token(authorization, _get_api_token()):
            await asyncio.to_thread(
                _emit_security_audit,
                "auth",
                "api_auth",
                str(request.url.path),
                {"method": request.method},
                "denied",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: valid Bearer token required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @application.get("/health", response_model=Union[HealthResponse, dict[str, Any]])
    async def health_check(
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ):
        await enforce_rate_limit(request)
        if not verify_bearer_token(authorization, _get_api_token()):
            return JSONResponse(status_code=200, content=minimal_health_payload("online"))

        free_probe = await router.probe_freellmapi_health()
        providers = router.get_provider_statuses()
        active_tier = router.current_tier()
        has_healthy = any(p.healthy for p in providers)
        service_status = "online" if active_tier == "TIER_0" else ("degraded" if has_healthy else "degraded")

        tools = await asyncio.to_thread(learning_engine.list_learned_tools)
        knowledge_summary = await asyncio.to_thread(learning_engine.knowledge.list_all)
        docs_count = int(knowledge_summary.get("documents_count", 0))
        q_count = int(knowledge_summary.get("quarantined_rules_count", 0))
        p_count = int(knowledge_summary.get("promoted_rules_count", 0))
        mem_status = await asyncio.to_thread(memory_store.status)
        queue_depth = await asyncio.to_thread(router.queue.pending_count)
        snaps_count = await asyncio.to_thread(mutation_engine.snapshots_count)
        active_runs = await asyncio.to_thread(checkpoint_store.active_count)

        return HealthResponse(
            status=service_status,  # type: ignore[arg-type]
            version=__version__,
            auth_required=True,
            active_tier=active_tier,  # type: ignore[arg-type]
            active_provider=router.active_provider,
            uptime_seconds=round(time.time() - START_TIME, 2),
            providers=providers,
            episodic_memory=mem_status,
            sandbox=get_sandbox_diagnostics(),
            offline_queue_depth=queue_depth,
            web_engine="ready",
            learned_tools=[str(t.get("name", "")) for t in tools if t.get("name")],
            learned_tools_count=len(tools),
            knowledge_docs=docs_count,
            knowledge_docs_count=docs_count,
            snapshots_count=snaps_count,
            freellmapi=free_probe["status"],  # type: ignore[arg-type]
            freellmapi_models_available=int(free_probe.get("models_available", 0)),
            last_routed_via=free_probe.get("last_routed_via"),
            quarantined_rules_count=q_count,
            promoted_rules_count=p_count,
            active_runs_count=active_runs,
        )

    @application.get("/memory", dependencies=[Depends(require_auth)])
    async def get_episodic_memory():
        mem_status = await asyncio.to_thread(memory_store.status)
        episodes = await asyncio.to_thread(memory_store.list_episodes, 30)
        return {
            "status": mem_status,
            "episodes": episodes,
        }

    @application.get("/knowledge", dependencies=[Depends(require_auth)])
    async def get_knowledge_base():
        return await asyncio.to_thread(learning_engine.knowledge.list_all)

    @application.get("/knowledge/quarantine", dependencies=[Depends(require_auth)])
    async def get_quarantined_knowledge():
        items = await asyncio.to_thread(learning_engine.knowledge.list_quarantined)
        return {"count": len(items), "items": items}

    @application.post("/knowledge/{rule_id}/promote", dependencies=[Depends(require_auth)])
    async def promote_quarantined_rule(
        rule_id: int,
        request: Request,
        verifier_passed: bool = False,
        verify_code: Optional[str] = None,
    ):
        effective_code = verify_code
        effective_passed = verifier_passed
        try:
            raw = await request.body()
            if raw:
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    if effective_code is None and isinstance(parsed.get("verify_code"), str):
                        effective_code = parsed["verify_code"]
                    if not effective_passed and isinstance(parsed.get("verifier_passed"), bool):
                        effective_passed = parsed["verifier_passed"]
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            logging.getLogger("ra_one.api").debug("Optional /knowledge/promote JSON body ignored: %s", exc)
        res = await asyncio.to_thread(
            learning_engine.knowledge.promote_rule,
            rule_id,
            effective_passed,
            "",
            effective_code,
        )
        await asyncio.to_thread(
            _emit_security_audit,
            "security",
            "api_knowledge",
            f"promote_rule:{rule_id}",
            {"ok": bool(res.get("ok")), "verifier_passed": effective_passed},
            "ok" if res.get("ok") else "denied",
        )
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=str(res.get("error", "Promotion denied")))
        return res

    @application.get("/tools/learned", dependencies=[Depends(require_auth)])
    async def get_learned_tools():
        tools = await asyncio.to_thread(learning_engine.list_learned_tools)
        return {
            "count": len(tools),
            "tools": tools,
        }

    @application.get("/tools/manifest", dependencies=[Depends(require_auth)])
    async def get_tool_manifests():
        manifests = tool_registry.list_manifests()
        return {"count": len(manifests), "tools": manifests}

    @application.get("/runs", dependencies=[Depends(require_auth)])
    async def list_runs():
        runs = await asyncio.to_thread(checkpoint_store.list_runs, 25)
        return {"count": len(runs), "runs": runs}

    @application.get("/runs/{run_id}", dependencies=[Depends(require_auth)])
    async def get_run(run_id: str):
        rec = await asyncio.to_thread(checkpoint_store.load_checkpoint, run_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        return rec

    @application.get("/runs/{run_id}/logs", dependencies=[Depends(require_auth)])
    async def get_run_logs(run_id: str):
        logs = await asyncio.to_thread(checkpoint_store.get_logs, run_id, 200)
        return {"run_id": run_id, "count": len(logs), "logs": logs}

    @application.post("/runs/{run_id}/cancel", dependencies=[Depends(require_auth)])
    async def cancel_run(run_id: str):
        cancelled = await asyncio.to_thread(checkpoint_store.request_cancel, run_id, "api_cancel")
        if not cancelled:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        return {"ok": True, "run_id": run_id, "cancelled": True}

    @application.get("/supervisor/status", dependencies=[Depends(require_auth)])
    async def get_supervisor_status():
        code, payload = await asyncio.to_thread(resolve_supervisor_status, supervisor_ipc)
        return JSONResponse(status_code=code, content=payload)

    @application.get("/providers/metrics", dependencies=[Depends(require_auth)])
    async def get_provider_metrics():
        return router.get_metrics_summary()

    @application.get("/mutations", dependencies=[Depends(require_auth)])
    async def list_mutations():
        try:
            mutations = await asyncio.to_thread(mutation_engine._load_ledger)
        except LedgerCorruptError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        snaps_count = await asyncio.to_thread(mutation_engine.snapshots_count)
        return {
            "allow_live_mutations": mutation_engine.is_live_mutations_enabled(),
            "snapshots_count": snaps_count,
            "mutations": mutations,
        }

    @application.post("/mutations/rollback", dependencies=[Depends(require_auth)])
    async def rollback_latest_mutation():
        try:
            result = await asyncio.to_thread(mutation_engine.rollback_latest)
        except LedgerCorruptError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        await asyncio.to_thread(
            _emit_security_audit,
            "mutation",
            "api_mutations",
            "rollback_latest",
            {"ok": bool(result.get("ok")), "target_file": result.get("target_file")},
            "ok" if result.get("ok") else "error",
        )
        if not result.get("ok"):
            raise HTTPException(status_code=404, detail=str(result.get("error", "No rollback available.")))
        return result

    @application.post("/mutations/{mutation_id}/apply", dependencies=[Depends(require_auth)])
    async def apply_staged_mutation(mutation_id: str):
        if not mutation_engine.is_live_mutations_enabled():
            await asyncio.to_thread(
                _emit_security_audit,
                "mutation",
                "api_mutations",
                f"apply:{mutation_id}",
                {"reason": "ALLOW_LIVE_MUTATIONS=false"},
                "denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Live mutations are disabled (ALLOW_LIVE_MUTATIONS=false).",
            )
        try:
            ledger = await asyncio.to_thread(mutation_engine._load_ledger)
        except LedgerCorruptError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Mutation '{mutation_id}' not found.")
        if rec.get("critic_approved") is not True:
            await asyncio.to_thread(
                _emit_security_audit,
                "mutation",
                "api_mutations",
                f"apply:{mutation_id}",
                {"reason": "missing_critic_approval"},
                "denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Staged mutation lacks verified Critic approval.",
            )
        result = await asyncio.to_thread(
            mutation_engine.apply_mutation,
            mutation_id,
            True,
            rec.get("code_sha256"),
        )
        await asyncio.to_thread(
            _emit_security_audit,
            "mutation",
            "api_mutations",
            f"apply:{mutation_id}",
            {"ok": bool(result.get("ok")), "target_file": rec.get("target_file")},
            "ok" if result.get("ok") else "error",
        )
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=str(result.get("error", "Failed to apply mutation.")))
        return result

    @application.post("/mutations/{mutation_id}/rollback", dependencies=[Depends(require_auth)])
    async def rollback_specific_mutation(mutation_id: str):
        try:
            result = await asyncio.to_thread(mutation_engine.rollback_mutation, mutation_id)
        except LedgerCorruptError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        await asyncio.to_thread(
            _emit_security_audit,
            "mutation",
            "api_mutations",
            f"rollback:{mutation_id}",
            {"ok": bool(result.get("ok"))},
            "ok" if result.get("ok") else "error",
        )
        if not result.get("ok"):
            err = str(result.get("error", "Rollback failed."))
            code = 404 if "not found" in err.lower() else 400
            raise HTTPException(status_code=code, detail=err)
        return result

    @application.get("/queue", dependencies=[Depends(require_auth)])
    async def get_offline_queue():
        pending_count = await asyncio.to_thread(router.queue.pending_count)
        items = await asyncio.to_thread(router.queue.list_pending)
        return {
            "pending_count": pending_count,
            "items": items,
        }

    @application.post("/queue/flush", dependencies=[Depends(require_auth)])
    async def flush_offline_queue():
        max_items = parse_positive_int(os.getenv("RA_ONE_FLUSH_MAX_ITEMS"), default=10, minimum=1, maximum=50)
        flush_deadline = float(parse_positive_int(os.getenv("RA_ONE_FLUSH_TIMEOUT_SECONDS"), default=60, minimum=5, maximum=300))
        max_attempts = parse_positive_int(os.getenv("RA_ONE_QUEUE_MAX_ATTEMPTS"), default=3, minimum=1, maximum=10)

        async def noop_emit(_event_type: str, _content: str) -> None:
            return None

        async def _run_queued_task(task_text: str) -> dict[str, Any]:
            q_run_id = checkpoint_store.new_run_id()
            q_guard = SupervisorGuard(ipc_client=supervisor_ipc)
            allowed_q, deny_q = await asyncio.to_thread(q_guard.check_run_allowed, q_run_id)
            if not allowed_q:
                is_killed_q = deny_q.startswith("supervisor_killed:")
                return {
                    "status": "killed" if is_killed_q else "blocked",
                    "outcome": "killed" if is_killed_q else "blocked",
                    "halt_reason": deny_q,
                }
            router.register_budget_scope(q_run_id, max_tokens=40000, max_usd=0.0)
            q_pol_ctx = PolicyContext.from_env(workdir=mutation_engine.base_dir)
            q_pol_ctx.supervisor_required = q_guard.required
            q_pol_ctx.supervisor_check_fn = q_guard.is_reachable_or_in_grace
            q_seq = {"n": 0}

            def _q_hb(st: dict[str, Any]) -> None:
                q_seq["n"] += 1
                seq_val = max(q_seq["n"], int(st.get("hb_seq", 0)))
                q_seq["n"] = seq_val
                usage = router.get_scope_usage(q_run_id)
                tok_val = max(int(st.get("tokens_used", 0)), int(usage.get("tokens_used", 0)))
                cost_val = max(float(st.get("cost_usd", 0.0)), float(usage.get("cost_usd", 0.0)))
                q_guard.send_heartbeat(
                    run_id=q_run_id,
                    seq=seq_val,
                    step=str(st.get("hb_step") or st.get("action") or "queue_flush"),
                    cost_usd=cost_val,
                    tokens_used=tok_val,
                )

            compiled_graph = build_agent_graph(
                router=router,
                memory=memory_store,
                emit=noop_emit,
                web_engine=web_engine,
                mutation_engine=mutation_engine,
                learning_engine=learning_engine,
                policy_context=q_pol_ctx,
                policy_engine=policy_engine,
                run_id=q_run_id,
                heartbeat_fn=_q_hb,
                kill_check_fn=q_guard.check_kill_or_unreachable,
            )
            initial_state = _make_initial_agent_state(task_text, max_iterations=5, target_file=None, run_id=q_run_id)
            return await compiled_graph.ainvoke(initial_state)

        worker = OfflineQueueWorker(
            queue=router.queue,
            runner_fn=_run_queued_task,
            max_attempts=max_attempts,
            deadline_seconds=flush_deadline,
        )
        res = await worker.process_once(limit=max_items)
        return {"flushed": res["flushed"], "results": res["results"]}

    @application.post("/chat", dependencies=[Depends(require_auth)])
    async def chat_endpoint(request: ChatRequest):
        if not chat_limiter.try_acquire():
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Concurrent /chat capacity exceeded. Retry shortly.",
                headers={"Retry-After": "5"},
            )

        slot_released = False

        def release_slot_once() -> None:
            nonlocal slot_released
            if not slot_released:
                slot_released = True
                chat_limiter.release()

        async def event_stream() -> AsyncGenerator[str, None]:
            queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()

            run_id = request.resume_run_id or checkpoint_store.new_run_id()

            async def emit(event_type: str, content: str) -> None:
                await asyncio.to_thread(checkpoint_store.append_log, run_id, event_type, content)
                await queue.put((event_type, content))

            async def run_graph() -> None:
                try:
                    await emit("telemetry", f"[RECEIVED] {request.message} (run_id={run_id})")

                    sup_guard = SupervisorGuard(ipc_client=supervisor_ipc)
                    allowed_chat, deny_chat = await asyncio.to_thread(sup_guard.check_run_allowed, run_id)
                    if not allowed_chat:
                        tag = "KILLED" if deny_chat.startswith("supervisor_killed:") else "BLOCKED"
                        await emit("error", f"[SUPERVISOR {tag}] Run refused (run 'raone reset' to clear): {deny_chat}")
                        return
                    pol_ctx = PolicyContext.from_env(
                        workdir=mutation_engine.base_dir,
                        allowed_domains=request.allow_net or None,
                        allowed_pins=request.allow_pins or None,
                    )
                    pol_ctx.supervisor_required = sup_guard.required
                    pol_ctx.supervisor_check_fn = sup_guard.is_reachable_or_in_grace

                    router.register_budget_scope(
                        run_id,
                        max_tokens=int(request.token_budget or 40000),
                        max_usd=float(request.budget_usd or 0.0),
                    )
                    if supervisor_ipc.configured:
                        router.set_scope_usage_reporter(
                            run_id,
                            lambda rid, payload: supervisor_ipc.report_gateway_usage(
                                run_id=rid,
                                cost_usd=float(payload.get("cost_usd", 0.0)),
                                tokens_used=int(payload.get("tokens_used", 0)),
                                provider=str(payload.get("provider", "")),
                                model=str(payload.get("model", "")),
                            ),
                        )
                    hb_seq = {"n": 0}

                    def _chat_hb(st: dict[str, Any]) -> None:
                        hb_seq["n"] += 1
                        seq_val = max(hb_seq["n"], int(st.get("hb_seq", 0)))
                        hb_seq["n"] = seq_val
                        usage = router.get_scope_usage(run_id)
                        tok_val = max(int(st.get("tokens_used", 0)), int(usage.get("tokens_used", 0)))
                        cost_val = max(float(st.get("cost_usd", 0.0)), float(usage.get("cost_usd", 0.0)))
                        sup_guard.send_heartbeat(
                            run_id=run_id,
                            seq=seq_val,
                            step=str(st.get("hb_step") or st.get("action") or "running"),
                            cost_usd=cost_val,
                            tokens_used=tok_val,
                        )

                    compiled_graph = build_agent_graph(
                        router=router,
                        memory=memory_store,
                        emit=emit,
                        web_engine=web_engine,
                        mutation_engine=mutation_engine,
                        learning_engine=learning_engine,
                        acceptance=request.acceptance,
                        policy_context=pol_ctx,
                        policy_engine=policy_engine,
                        checkpoint_store=checkpoint_store,
                        audit_logger=audit_logger,
                        run_id=run_id,
                        budget_usd=request.budget_usd,
                        token_budget_override=request.token_budget,
                        loop_deadline_override=request.wall_clock_seconds,
                        heartbeat_fn=_chat_hb,
                        kill_check_fn=sup_guard.check_kill_or_unreachable,
                        cancel_check_fn=lambda: checkpoint_store.is_cancelled(run_id),
                    )

                    loaded_ckpt = (
                        await asyncio.to_thread(checkpoint_store.load_checkpoint, request.resume_run_id)
                        if request.resume_run_id
                        else None
                    )
                    if loaded_ckpt and isinstance(loaded_ckpt.get("state"), dict):
                        initial_state: AgentState = dict(loaded_ckpt["state"])  # type: ignore[assignment]
                        initial_state["run_id"] = run_id
                    else:
                        initial_state = _make_initial_agent_state(
                            request.message,
                            max_iterations=request.max_iterations,
                            target_file=request.target_file,
                            run_id=run_id,
                        )
                        await asyncio.to_thread(
                            checkpoint_store.create_run,
                            request.message,
                            request.acceptance.model_dump() if request.acceptance else {},
                            {"allowed_net": request.allow_net, "allowed_pins": request.allow_pins},
                            {"budget_usd": request.budget_usd, "token_budget": request.token_budget},
                            dict(initial_state),
                            run_id,
                        )

                    final_state = await compiled_graph.ainvoke(initial_state)
                    final_status = str(final_state.get("status", ""))
                    if final_status in ("verified", "approved"):
                        await asyncio.to_thread(
                            checkpoint_store.finish_run,
                            run_id,
                            "done",
                            str(final_state.get("confidence", "high")),
                            "",
                            dict(final_state),
                            "COMPLETED",
                        )
                        output_msg = final_state.get("final_response") or final_state.get("execution_output") or "Verified."
                        await emit("final", output_msg)
                    else:
                        summary = (
                            final_state.get("halt_reason")
                            or final_state.get("critique")
                            or final_state.get("traceback")
                            or "Max iterations reached."
                        )
                        if final_status == "cancelled" or final_state.get("outcome") == "cancelled":
                            outcome_val = "cancelled"
                            lifecycle_val = "CANCELLED"
                        elif final_status in ("budget_halted", "killed") or final_state.get("outcome") == "killed":
                            outcome_val = "killed"
                            lifecycle_val = "KILLED"
                        else:
                            outcome_val = "blocked"
                            lifecycle_val = "BLOCKED"
                        await asyncio.to_thread(
                            checkpoint_store.finish_run,
                            run_id,
                            outcome_val,
                            str(final_state.get("confidence", "low")),
                            str(summary),
                            dict(final_state),
                            lifecycle_val,
                        )
                        await emit(
                            "error",
                            f"[CIRCUIT BREAKER] Loop halted ({outcome_val}) after {final_state.get('iteration_count', 0)} iterations: {summary}",
                        )
                except RequestLevelError as exc:
                    err_text = str(exc)
                    await asyncio.to_thread(checkpoint_store.finish_run, run_id, "blocked", "low", err_text)
                    await emit("error", f"[REQUEST ERROR] Invalid request not queued for offline retry: {err_text}")
                except Exception as exc:
                    err_text = str(exc)
                    await asyncio.to_thread(checkpoint_store.finish_run, run_id, "blocked", "low", err_text)
                    if "HYDRA_EXHAUSTED" in err_text:
                        task_id = router.queue.enqueue(request.message, err_text)
                        await emit(
                            "error",
                            f"[TIER 3 QUEUE] All providers unreachable. Task #{task_id} persisted to offline queue: {err_text}",
                        )
                    else:
                        await emit("error", f"CRITICAL FAILURE: {err_text}")
                finally:
                    await queue.put(("__DONE__", ""))

            task = asyncio.create_task(run_graph())
            try:
                while True:
                    event_type, content = await queue.get()
                    if event_type == "__DONE__":
                        break
                    yield format_sse(event_type, content)
            finally:
                if not task.done():
                    task.cancel()
                release_slot_once()

        try:
            return StreamingResponse(
                event_stream(),
                media_type="text/event-stream",
                background=BackgroundTask(release_slot_once),
            )
        except Exception:
            release_slot_once()
            raise

    return application


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=resolve_bind_host(),
        port=resolve_bind_port(),
    )
