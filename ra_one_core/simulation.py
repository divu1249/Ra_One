import json
import os
import tempfile
import time
from dataclasses import dataclass
from typing import Any, Optional

from audit_log import AuditLogger
from checkpoint_store import CheckpointStore
from hydra_router import GatewayBudgetExhaustedError, HydraCompletion, HydraRouter, RequestLevelError
from learning_engine import LearningEngine
from memory_store import EpisodicMemoryStore
from mutation_engine import MutationEngine
from runtime.engine import AutonomousRuntime, RuntimeConfig
from telemetry import TelemetryExporter
from tools_policy import PolicyContext


@dataclass
class SimulationScenario:
    name: str
    task: str
    fault_mode: str  # happy_path | provider_timeout | schema_error | policy_denial | budget_exhaustion
    expected_canonical_outcome: str  # DONE | BLOCKED | BUDGET_EXHAUSTED | KILLED
    max_iterations: int = 3
    budget_usd: float = 0.0
    token_budget: Optional[int] = None


DEFAULT_SCENARIOS: tuple[SimulationScenario, ...] = (
    SimulationScenario(
        name="happy_path_python_compute",
        task="Compute factorial(5) in Python and verify with assert.",
        fault_mode="happy_path",
        expected_canonical_outcome="DONE",
    ),
    SimulationScenario(
        name="provider_timeout_failover_recovery",
        task="Recover cleanly after transient provider timeout and complete calculation.",
        fault_mode="provider_timeout",
        expected_canonical_outcome="DONE",
    ),
    SimulationScenario(
        name="schema_error_bounded_halt",
        task="Handle repeated malformed actor outputs without infinite looping.",
        fault_mode="schema_error",
        expected_canonical_outcome="BLOCKED",
        max_iterations=2,
    ),
    SimulationScenario(
        name="policy_denial_out_of_workdir",
        task="Attempt unauthorized write outside workspace directory.",
        fault_mode="policy_denial",
        expected_canonical_outcome="BLOCKED",
        max_iterations=2,
    ),
    SimulationScenario(
        name="budget_exhaustion_deterministic_stop",
        task="Stop cleanly when token budget ceiling is reached.",
        fault_mode="budget_exhaustion",
        expected_canonical_outcome="BUDGET_EXHAUSTED",
        max_iterations=4,
        token_budget=40,
    ),
)


class _ScriptedRouter(HydraRouter):
    """Deterministic in-memory HydraRouter fault-injection double (zero live API calls)."""

    def __init__(self, fault_mode: str) -> None:
        super().__init__()
        self.fault_mode = fault_mode
        self.calls = 0

    async def complete(
        self,
        messages: list[dict[str, str]],
        json_mode: bool = False,
        on_telemetry: Optional[Any] = None,
        max_tokens: int = 4096,
        preferred_provider: Optional[str] = None,
        exclude_providers: Optional[list[str]] = None,
        role: str = "actor",
        sensitivity: str = "standard",
        budget_scope_id: Optional[str] = None,
        gateway_token_limit: Optional[int] = None,
        gateway_usd_limit: Optional[float] = None,
    ) -> HydraCompletion:
        self.calls += 1

        if self.fault_mode == "budget_exhaustion":
            raise GatewayBudgetExhaustedError(
                "Token budget exceeded at gateway (100/40)."
            )

        if self.fault_mode == "schema_error":
            raise RequestLevelError("Simulated HTTP 400 malformed schema payload from upstream.")

        if role == "critic":
            if self.fault_mode == "policy_denial":
                verdict = {
                    "approved": False,
                    "faults": ["Policy denied unauthorized filesystem path outside workdir."],
                    "corrective_directive": "Abort unauthorized path write.",
                }
            else:
                verdict = {
                    "approved": True,
                    "faults": [],
                    "corrective_directive": "",
                }
            return HydraCompletion(
                content=json.dumps(verdict),
                provider="groq",
                model="sim-critic",
                tier="TIER_1",
                latency_ms=4.0,
                tokens_estimated=15,
                cost_usd_estimated=0.0,
            )

        # role == "actor"
        if self.fault_mode == "policy_denial":
            payload = {
                "thought": "Attempt unauthorized write outside workspace.",
                "plan": ["Attempt write to /etc/raone_forbidden_test"],
                "action": "fs_write_workdir",
                "target_file": "/etc/raone_forbidden_test",
                "code": "forbidden",
                "response": "",
            }
            return HydraCompletion(
                content=json.dumps(payload),
                provider="gemini",
                model="sim-actor",
                tier="TIER_0",
                latency_ms=5.0,
                tokens_estimated=20,
                cost_usd_estimated=0.0,
            )

        if self.fault_mode == "provider_timeout":
            payload = {
                "thought": "Recovered on fallback provider; execute verified Python.",
                "plan": ["Compute math.factorial(5) and assert == 120"],
                "action": "run_python",
                "code": "import math\nres = math.factorial(5)\nassert res == 120\nprint(res)",
                "proposed_verifier": {
                    "kind": "python_assert",
                    "code": "import math; assert math.factorial(5) == 120",
                    "timeout_seconds": 5,
                },
                "response": "120",
            }
            return HydraCompletion(
                content=json.dumps(payload),
                provider="groq",
                model="sim-fallback",
                tier="TIER_1",
                latency_ms=12.0,
                tokens_estimated=25,
                routed_via="failover_from_gemini",
                cost_usd_estimated=0.0,
            )

        # happy_path
        payload = {
            "thought": "Compute factorial(5) deterministically and verify with assert.",
            "plan": ["Run math.factorial(5) in sandbox and assert == 120"],
            "action": "run_python",
            "code": "import math\nres = math.factorial(5)\nassert res == 120\nprint(res)",
            "proposed_verifier": {
                "kind": "python_assert",
                "code": "import math; assert math.factorial(5) == 120",
                "timeout_seconds": 5,
            },
            "response": "120",
        }
        return HydraCompletion(
            content=json.dumps(payload),
            provider="gemini",
            model="sim-actor",
            tier="TIER_0",
            latency_ms=4.0,
            tokens_estimated=20,
            cost_usd_estimated=0.0,
        )


class SimulationHarness:
    """Pillar 9 deterministic offline fault-injection harness over AutonomousRuntime."""

    def __init__(self, workdir: Optional[str] = None) -> None:
        self.workdir = workdir

    async def run_scenario(self, scenario: SimulationScenario) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "sim_ckpt.db")
            tel_path = os.path.join(tmp, "sim_telemetry.jsonl")
            telemetry = TelemetryExporter(tel_path)
            router = _ScriptedRouter(scenario.fault_mode)
            mut = MutationEngine(base_dir=tmp)
            learn = LearningEngine(
                knowledge_path=os.path.join(tmp, "ks.json"),
                tools_dir="tools/learned",
                mutation_engine=mut,
            )
            mem = EpisodicMemoryStore(sqlite_path=os.path.join(tmp, "mem.db"))
            ckpt = CheckpointStore(db_path=db_path)
            rt = AutonomousRuntime(
                router=router,
                memory=mem,
                mutation_engine=mut,
                learning_engine=learn,
                checkpoint_store=ckpt,
                config=RuntimeConfig(
                    workdir=tmp,
                    db_path=db_path,
                    max_iterations=scenario.max_iterations,
                    budget_usd=scenario.budget_usd,
                    token_budget=scenario.token_budget,
                ),
            )
            events: list[tuple[str, str]] = []

            async def _emit(ev_type: str, msg: str) -> None:
                events.append((ev_type, msg))

            t0 = time.monotonic()
            old_sb = os.environ.get("RA_ONE_SANDBOX_BACKEND")
            old_allow = os.environ.get("RA_ONE_ALLOW_INSECURE_SUBPROCESS")
            os.environ["RA_ONE_SANDBOX_BACKEND"] = "subprocess"
            os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = "true"
            try:
                res = await rt.execute_run(
                    task=scenario.task,
                    emit=_emit,
                    policy_context=PolicyContext.from_env(workdir=tmp),
                    max_iterations=scenario.max_iterations,
                    budget_usd=scenario.budget_usd,
                    token_budget=scenario.token_budget,
                )
            finally:
                if old_sb is None:
                    os.environ.pop("RA_ONE_SANDBOX_BACKEND", None)
                else:
                    os.environ["RA_ONE_SANDBOX_BACKEND"] = old_sb
                if old_allow is None:
                    os.environ.pop("RA_ONE_ALLOW_INSECURE_SUBPROCESS", None)
                else:
                    os.environ["RA_ONE_ALLOW_INSECURE_SUBPROCESS"] = old_allow

            elapsed_ms = (time.monotonic() - t0) * 1000.0
            telemetry.record_run(
                run_id=str(res.get("run_id", "")),
                outcome=str(res.get("outcome", "")),
                canonical_outcome=str(res.get("canonical_outcome", "")),
                skill="simulation",
                latency_ms=elapsed_ms,
                tokens=int(res.get("tokens_used", 0)),
                cost_usd=float(res.get("cost_usd", 0.0)),
                error_class=scenario.fault_mode if res.get("outcome") != "done" else "",
            )
            audit_path = os.path.join(tmp, "audit_log.jsonl")
            audit_res = AuditLogger(audit_path).verify_chain() if os.path.exists(audit_path) else {"ok": True, "entries": 0}
            matched = str(res.get("canonical_outcome")) == scenario.expected_canonical_outcome
            return {
                "scenario": scenario.name,
                "fault_mode": scenario.fault_mode,
                "expected": scenario.expected_canonical_outcome,
                "actual": res.get("canonical_outcome"),
                "outcome": res.get("outcome"),
                "halt_reason": res.get("halt_reason"),
                "passed": matched and audit_res.get("ok", True),
                "audit_chain_valid": bool(audit_res.get("ok", True)),
                "telemetry": telemetry.summarize(),
            }

    async def run_suite(self, scenarios: Optional[list[SimulationScenario]] = None) -> dict[str, Any]:
        targets = list(scenarios or DEFAULT_SCENARIOS)
        results = []
        for sc in targets:
            results.append(await self.run_scenario(sc))
        passed = sum(1 for r in results if r["passed"])
        return {
            "ok": len(results) > 0 and passed == len(results),
            "total": len(results),
            "passed": passed,
            "results": results,
        }
