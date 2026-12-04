import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

from checkpoint_store import CheckpointStore, resolve_exit_code
from hydra_router import HydraRouter, RequestLevelError
from learning_engine import LearningEngine
from memory_store import EpisodicMemoryStore
from mutation_engine import MutationEngine
from runtime.state_machine import TaskLifecycleState, TaskStateTracker
from schemas import AcceptanceSpec
from tools_policy import PolicyContext, PolicyEngine
from web_engine import WebIntelligenceEngine


EmitFn = Callable[[str, str], Awaitable[None]]


@dataclass
class RuntimeConfig:
    workdir: str = "."
    db_path: str = "data/ra_one_checkpoints.db"
    max_iterations: int = 5
    budget_usd: float = 0.0
    token_budget: Optional[int] = None
    wall_seconds: Optional[float] = None


class AutonomousRuntime:
    """Orchestrates deterministic task execution, checkpoints, cancellation, and terminal states."""

    def __init__(
        self,
        router: Optional[HydraRouter] = None,
        memory: Optional[EpisodicMemoryStore] = None,
        mutation_engine: Optional[MutationEngine] = None,
        learning_engine: Optional[LearningEngine] = None,
        web_engine: Optional[WebIntelligenceEngine] = None,
        checkpoint_store: Optional[CheckpointStore] = None,
        policy_engine: Optional[PolicyEngine] = None,
        config: Optional[RuntimeConfig] = None,
    ) -> None:
        self.config = config or RuntimeConfig()
        self.mutation_engine = mutation_engine or MutationEngine(base_dir=self.config.workdir)
        self.learning_engine = learning_engine or LearningEngine(mutation_engine=self.mutation_engine)
        self.memory = memory or EpisodicMemoryStore()
        self.router = router or HydraRouter()
        self.checkpoint_store = checkpoint_store or CheckpointStore(db_path=self.config.db_path)
        self.policy_engine = policy_engine or PolicyEngine()
        self.web_engine = web_engine or WebIntelligenceEngine(knowledge_store=self.learning_engine.knowledge)

    @staticmethod
    def build_initial_state(
        run_id: str,
        task: str,
        max_iterations: int,
        target_file: Optional[str] = None,
    ) -> dict[str, Any]:
        return {
            "run_id": run_id,
            "task": task,
            "lifecycle_state": TaskLifecycleState.CREATED.value,
            "lifecycle_history": [],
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
        }

    async def execute_run(
        self,
        task: str,
        emit: EmitFn,
        *,
        acceptance: Optional[AcceptanceSpec] = None,
        policy_context: Optional[PolicyContext] = None,
        max_iterations: Optional[int] = None,
        target_file: Optional[str] = None,
        resume_run_id: Optional[str] = None,
        budget_usd: Optional[float] = None,
        token_budget: Optional[int] = None,
        wall_seconds: Optional[float] = None,
        heartbeat_fn: Optional[Callable[[dict[str, Any]], None]] = None,
        kill_check_fn: Optional[Callable[[], Optional[str]]] = None,
    ) -> dict[str, Any]:
        max_iter = max_iterations if max_iterations is not None else self.config.max_iterations
        pol_ctx = policy_context or PolicyContext.from_env(workdir=self.mutation_engine.base_dir)
        allowed_doms = set(pol_ctx.allowed_domains) if pol_ctx.allowed_domains else None
        web = self.web_engine
        if allowed_doms is not None:
            web = WebIntelligenceEngine(knowledge_store=self.learning_engine.knowledge, allowed_domains=allowed_doms)

        if resume_run_id:
            loaded = self.checkpoint_store.load_checkpoint(resume_run_id)
            if not loaded:
                return {
                    "ok": False,
                    "run_id": resume_run_id,
                    "outcome": "blocked",
                    "lifecycle_state": TaskLifecycleState.BLOCKED.value,
                    "confidence": "low",
                    "exit_code": 2,
                    "halt_reason": f"Checkpoint '{resume_run_id}' not found.",
                    "final_response": "",
                    "iterations": 0,
                    "tokens_used": 0,
                    "cost_usd": 0.0,
                }
            run_id = resume_run_id
            initial_state = dict(loaded["state"])
            initial_state["run_id"] = run_id
            initial_state["task"] = loaded["task"]
            initial_state["max_iterations"] = int(initial_state.get("max_iterations") or max_iter)
            if loaded.get("acceptance") and acceptance is None:
                acceptance = AcceptanceSpec.model_validate(loaded["acceptance"])
        else:
            run_id = self.checkpoint_store.new_run_id()
            initial_state = self.build_initial_state(
                run_id=run_id,
                task=task,
                max_iterations=max_iter,
                target_file=target_file,
            )
            self.checkpoint_store.create_run(
                run_id=run_id,
                task=task,
                acceptance=acceptance.model_dump() if acceptance else {},
                policy={
                    "allowed_domains": list(pol_ctx.allowed_domains),
                    "allowed_pins": list(pol_ctx.allowed_pins),
                    "allowed_serial_ports": list(pol_ctx.allowed_serial_ports),
                },
                budgets={
                    "budget_usd": budget_usd if budget_usd is not None else self.config.budget_usd,
                    "token_budget": token_budget if token_budget is not None else self.config.token_budget,
                    "wall_seconds": wall_seconds if wall_seconds is not None else self.config.wall_seconds,
                    "max_iterations": max_iter,
                },
                initial_state=dict(initial_state),
            )

        from agent_graph import build_agent_graph

        eff_tok = token_budget if token_budget is not None else self.config.token_budget
        eff_usd = budget_usd if budget_usd is not None else self.config.budget_usd
        self.router.register_budget_scope(
            run_id,
            max_tokens=int(eff_tok or 0),
            max_usd=float(eff_usd or 0.0),
        )

        def _cancel_check() -> bool:
            return self.checkpoint_store.is_cancelled(run_id)

        compiled = build_agent_graph(
            router=self.router,
            memory=self.memory,
            emit=emit,
            web_engine=web,
            mutation_engine=self.mutation_engine,
            learning_engine=self.learning_engine,
            acceptance=acceptance,
            policy_context=pol_ctx,
            policy_engine=self.policy_engine,
            checkpoint_store=self.checkpoint_store,
            run_id=run_id,
            budget_usd=budget_usd if budget_usd is not None else self.config.budget_usd,
            token_budget_override=token_budget if token_budget is not None else self.config.token_budget,
            loop_deadline_override=wall_seconds if wall_seconds is not None else self.config.wall_seconds,
            heartbeat_fn=heartbeat_fn,
            kill_check_fn=kill_check_fn,
            cancel_check_fn=_cancel_check,
        )

        try:
            final_state = await compiled.ainvoke(initial_state)
            final_status = str(final_state.get("status", ""))
            lifecycle = str(final_state.get("lifecycle_state") or "")
            if final_status == "cancelled" or lifecycle == TaskLifecycleState.CANCELLED.value:
                outcome = "cancelled"
                lifecycle = TaskLifecycleState.CANCELLED.value
            elif final_status in ("verified", "approved"):
                outcome = "done"
                lifecycle = TaskLifecycleState.COMPLETED.value
            elif final_status in ("budget_halted", "killed") or final_state.get("outcome") == "killed":
                outcome = "killed"
                lifecycle = TaskLifecycleState.KILLED.value
            elif final_state.get("outcome") in ("done", "blocked", "killed", "cancelled", "failed") and final_status not in ("halted", "rejected"):
                outcome = str(final_state.get("outcome"))
            else:
                outcome = "blocked"
                if not lifecycle:
                    lifecycle = TaskLifecycleState.BLOCKED.value
            kill_reason = str(final_state.get("halt_reason", ""))
            confidence = str(final_state.get("confidence", "high"))
        except RequestLevelError as exc:
            latest = self.checkpoint_store.load_checkpoint(run_id)
            final_state = dict(latest["state"]) if (latest and isinstance(latest.get("state"), dict)) else dict(initial_state)
            raw_cur = str(final_state.get("lifecycle_state") or TaskLifecycleState.CREATED.value)
            try:
                cur_st = TaskLifecycleState(raw_cur)
            except ValueError:
                cur_st = TaskLifecycleState.CREATED
            tracker = TaskStateTracker(run_id, initial_state=cur_st, history=list(final_state.get("lifecycle_history") or []))
            if not tracker.is_terminal:
                tracker.transition(TaskLifecycleState.BLOCKED, str(exc))
            final_state["lifecycle_state"] = tracker.state.value
            final_state["lifecycle_history"] = tracker.history
            outcome = "blocked"
            lifecycle = tracker.state.value
            confidence = "low"
            kill_reason = f"RequestLevelError: {exc}"
        except Exception as exc:
            err_text = str(exc)
            if "HYDRA_EXHAUSTED" in err_text:
                self.router.queue.enqueue(task, err_text)
            latest = self.checkpoint_store.load_checkpoint(run_id)
            final_state = dict(latest["state"]) if (latest and isinstance(latest.get("state"), dict)) else dict(initial_state)
            raw_cur = str(final_state.get("lifecycle_state") or TaskLifecycleState.CREATED.value)
            try:
                cur_st = TaskLifecycleState(raw_cur)
            except ValueError:
                cur_st = TaskLifecycleState.CREATED
            tracker = TaskStateTracker(run_id, initial_state=cur_st, history=list(final_state.get("lifecycle_history") or []))
            if not tracker.is_terminal:
                tracker.transition(TaskLifecycleState.FAILED, err_text)
            final_state["lifecycle_state"] = tracker.state.value
            final_state["lifecycle_history"] = tracker.history
            outcome = "failed"
            lifecycle = tracker.state.value
            confidence = "low"
            kill_reason = err_text

        exit_code = self.checkpoint_store.finish_run(
            run_id=run_id,
            outcome=outcome,
            confidence=confidence,
            kill_reason=kill_reason,
            state=dict(final_state),
            lifecycle_state=lifecycle,
        )
        from checkpoint_store import canonical_outcome

        return {
            "ok": outcome == "done",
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
            "lifecycle_history": final_state.get("lifecycle_history", []),
        }
