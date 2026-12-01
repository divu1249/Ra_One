import asyncio
import json
import os
import sys
import time
from typing import Any, AsyncGenerator, Optional, Union

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from agent_graph import AgentState, build_agent_graph
from hydra_router import HydraRouter
from learning_engine import LearningEngine
from memory_store import EpisodicMemoryStore
from mutation_engine import MutationEngine
from schemas import ChatRequest, HealthResponse
from security import (
    ConcurrencyLimiter,
    InMemoryRateLimiter,
    minimal_health_payload,
    parse_allowed_origins,
    parse_positive_int,
    resolve_bind_host,
    resolve_bind_port,
    resolve_client_ip,
    verify_bearer_token,
)
from web_engine import WebIntelligenceEngine


load_dotenv()

START_TIME = time.time()


def _get_api_token() -> str:
    return os.getenv("RA_ONE_API_TOKEN", "").strip()


def _is_trust_proxy_enabled() -> bool:
    return os.getenv("RA_ONE_TRUST_PROXY", "false").strip().lower() == "true"


def format_sse(event_type: str, content: str) -> str:
    payload = json.dumps({"type": event_type, "content": content})
    return f"data: {payload}\n\n"


def create_app() -> FastAPI:
    allowed_origins = parse_allowed_origins(os.getenv("RA_ONE_ALLOWED_ORIGINS"))
    rate_limit_requests = parse_positive_int(os.getenv("RA_ONE_RATE_LIMIT_REQUESTS"), default=60, minimum=1, maximum=10000)
    rate_limit_window = float(parse_positive_int(os.getenv("RA_ONE_RATE_LIMIT_WINDOW_SECONDS"), default=60, minimum=1, maximum=3600))
    max_concurrent_chats = parse_positive_int(os.getenv("RA_ONE_MAX_CONCURRENT_CHATS"), default=4, minimum=1, maximum=128)

    rate_limiter = InMemoryRateLimiter(max_requests=rate_limit_requests, window_seconds=rate_limit_window)
    chat_limiter = ConcurrencyLimiter(max_concurrent=max_concurrent_chats)

    application = FastAPI(title="Ra.One 2.0 Autonomous Core", version="2.0.0")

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

    application.state.router = router
    application.state.memory_store = memory_store
    application.state.mutation_engine = mutation_engine
    application.state.learning_engine = learning_engine
    application.state.web_engine = web_engine
    application.state.rate_limiter = rate_limiter
    application.state.chat_limiter = chat_limiter

    async def enforce_rate_limit(request: Request) -> None:
        client_ip = resolve_client_ip(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            trust_proxy=_is_trust_proxy_enabled(),
        )
        allowed, retry_after = rate_limiter.check(client_ip)
        if not allowed:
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

        tools = learning_engine.list_learned_tools()
        knowledge_summary = learning_engine.knowledge.list_all()
        docs_count = int(knowledge_summary.get("documents_count", 0))

        return HealthResponse(
            status=service_status,  # type: ignore[arg-type]
            auth_required=True,
            active_tier=active_tier,  # type: ignore[arg-type]
            active_provider=router.active_provider,
            uptime_seconds=round(time.time() - START_TIME, 2),
            providers=providers,
            episodic_memory=memory_store.status(),
            sandbox={
                "ready": True,
                "python_executable": sys.executable,
                "timeout_seconds": int(os.getenv("SANDBOX_TIMEOUT_SECONDS", "10")),
            },
            offline_queue_depth=router.queue.pending_count(),
            web_engine="ready",
            learned_tools=[str(t.get("name", "")) for t in tools if t.get("name")],
            learned_tools_count=len(tools),
            knowledge_docs=docs_count,
            knowledge_docs_count=docs_count,
            snapshots_count=mutation_engine.snapshots_count(),
            freellmapi=free_probe["status"],  # type: ignore[arg-type]
            freellmapi_models_available=int(free_probe.get("models_available", 0)),
            last_routed_via=free_probe.get("last_routed_via"),
        )

    @application.get("/memory", dependencies=[Depends(require_auth)])
    async def get_episodic_memory():
        return {
            "status": memory_store.status(),
            "episodes": memory_store.list_episodes(limit=30),
        }

    @application.get("/knowledge", dependencies=[Depends(require_auth)])
    async def get_knowledge_base():
        return learning_engine.knowledge.list_all()

    @application.get("/tools/learned", dependencies=[Depends(require_auth)])
    async def get_learned_tools():
        tools = learning_engine.list_learned_tools()
        return {
            "count": len(tools),
            "tools": tools,
        }

    @application.get("/mutations", dependencies=[Depends(require_auth)])
    async def list_mutations():
        return {
            "allow_live_mutations": mutation_engine.is_live_mutations_enabled(),
            "snapshots_count": mutation_engine.snapshots_count(),
            "mutations": mutation_engine._load_ledger(),
        }

    @application.post("/mutations/rollback", dependencies=[Depends(require_auth)])
    async def rollback_latest_mutation():
        result = mutation_engine.rollback_latest()
        if not result.get("ok"):
            raise HTTPException(status_code=404, detail=str(result.get("error", "No rollback available.")))
        return result

    @application.post("/mutations/{mutation_id}/apply", dependencies=[Depends(require_auth)])
    async def apply_staged_mutation(mutation_id: str):
        if not mutation_engine.is_live_mutations_enabled():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Live mutations are disabled (ALLOW_LIVE_MUTATIONS=false).",
            )
        ledger = mutation_engine._load_ledger()
        rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Mutation '{mutation_id}' not found.")
        if rec.get("critic_approved") is not True:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Staged mutation lacks verified Critic approval.",
            )
        result = mutation_engine.apply_mutation(mutation_id, critic_approved=True)
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=str(result.get("error", "Failed to apply mutation.")))
        return result

    @application.post("/mutations/{mutation_id}/rollback", dependencies=[Depends(require_auth)])
    async def rollback_specific_mutation(mutation_id: str):
        ledger = mutation_engine._load_ledger()
        rec = next((r for r in ledger if r.get("mutation_id") == mutation_id), None)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Mutation '{mutation_id}' not found.")
        rel = str(rec.get("target_file", ""))
        base_real = os.path.realpath(mutation_engine.base_dir)
        target_real = os.path.realpath(os.path.join(base_real, rel))
        if os.path.commonpath([base_real, target_real]) != base_real or target_real == base_real:
            raise HTTPException(status_code=403, detail="Rollback target escapes workspace containment.")
        restored = mutation_engine._restore_from_snapshot(target_real, rec.get("snapshot_path"))
        if not restored:
            raise HTTPException(status_code=400, detail="Snapshot missing for rollback.")
        rec["status"] = "rolled_back"
        mutation_engine._save_ledger(ledger)
        return {"ok": True, "mutation_id": mutation_id, "target_file": rel, "status": "rolled_back"}

    @application.get("/queue", dependencies=[Depends(require_auth)])
    async def get_offline_queue():
        return {
            "pending_count": router.queue.pending_count(),
            "items": router.queue.list_pending(),
        }

    @application.post("/queue/flush", dependencies=[Depends(require_auth)])
    async def flush_offline_queue():
        pending = router.queue.list_pending()
        results: list[dict[str, Any]] = []

        async def noop_emit(_event_type: str, _content: str) -> None:
            return None

        for item in pending:
            item_id = int(item.get("id", 0))
            task_text = str(item.get("task", ""))
            if not task_text:
                continue
            compiled_graph = build_agent_graph(
                router=router,
                memory=memory_store,
                emit=noop_emit,
                web_engine=web_engine,
                mutation_engine=mutation_engine,
                learning_engine=learning_engine,
            )
            initial_state: AgentState = {
                "task": task_text,
                "memory_context": [],
                "learned_rules": [],
                "web_context": "",
                "source_urls": [],
                "plan": [],
                "generated_code": "",
                "target_file": None,
                "query": None,
                "url": None,
                "tool_name": None,
                "tool_description": None,
                "pending_mutation_id": None,
                "action": "",
                "execution_output": "",
                "exit_code": 0,
                "traceback": "",
                "critique": "",
                "iteration_count": 0,
                "max_iterations": 5,
                "status": "init",
                "final_response": "",
                "actor_raw": "",
            }
            try:
                final_state = await compiled_graph.ainvoke(initial_state)
                final_status = str(final_state.get("status", "failed"))
                if final_status != "queued":
                    router.queue.mark_flushed(item_id)
                results.append({"id": item_id, "status": final_status})
            except Exception as exc:
                results.append({"id": item_id, "status": "failed", "error": str(exc)})

        flushed_count = sum(1 for r in results if r.get("status") not in ("queued", "failed"))
        return {"flushed": flushed_count, "results": results}

    @application.post("/chat", dependencies=[Depends(require_auth)])
    async def chat_endpoint(request: ChatRequest):
        if not chat_limiter.try_acquire():
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Concurrent /chat capacity exceeded. Retry shortly.",
                headers={"Retry-After": "5"},
            )

        async def event_stream() -> AsyncGenerator[str, None]:
            queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()

            async def emit(event_type: str, content: str) -> None:
                await queue.put((event_type, content))

            async def run_graph() -> None:
                try:
                    await emit("telemetry", f"[RECEIVED] {request.message}")

                    compiled_graph = build_agent_graph(
                        router=router,
                        memory=memory_store,
                        emit=emit,
                        web_engine=web_engine,
                        mutation_engine=mutation_engine,
                        learning_engine=learning_engine,
                    )

                    initial_state: AgentState = {
                        "task": request.message,
                        "memory_context": [],
                        "learned_rules": [],
                        "web_context": "",
                        "source_urls": [],
                        "plan": [],
                        "generated_code": "",
                        "target_file": request.target_file,
                        "query": None,
                        "url": None,
                        "tool_name": None,
                        "tool_description": None,
                        "pending_mutation_id": None,
                        "action": "",
                        "execution_output": "",
                        "exit_code": 0,
                        "traceback": "",
                        "critique": "",
                        "iteration_count": 0,
                        "max_iterations": request.max_iterations,
                        "status": "init",
                        "final_response": "",
                        "actor_raw": "",
                    }

                    final_state = await compiled_graph.ainvoke(initial_state)
                    if final_state.get("status") in ("verified", "approved"):
                        output_msg = final_state.get("final_response") or final_state.get("execution_output") or "Verified."
                        await emit("final", output_msg)
                    else:
                        summary = final_state.get("critique") or final_state.get("traceback") or "Max iterations reached."
                        await emit(
                            "error",
                            f"[CIRCUIT BREAKER] Loop halted after {final_state.get('iteration_count', 0)} iterations: {summary}",
                        )
                except Exception as exc:
                    err_text = str(exc)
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
                chat_limiter.release()

        try:
            return StreamingResponse(event_stream(), media_type="text/event-stream")
        except Exception:
            chat_limiter.release()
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
