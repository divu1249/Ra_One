from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, model_validator

from version import __version__


SSEEventType = Literal[
    "telemetry",
    "memory",
    "actor",
    "code",
    "critic",
    "error",
    "final",
]

TerminalOutcome = Literal["done", "blocked", "killed"]
CanonicalOutcome = Literal["DONE", "BLOCKED", "BUDGET_EXHAUSTED", "KILLED"]
ConfidenceLevel = Literal["high", "medium", "low"]
ErrorClass = Literal["transient", "request_level", "logic", "environmental", "safety"]
KnowledgeStatus = Literal["quarantined", "promoted"]
MutationTier = Literal["A", "B", "C"]

VerifierKind = Literal[
    "python_assert",
    "python_test",
    "file_exists",
    "file_contains",
    "file_regex",
    "json_valid",
    "http_check",
    "range_check",
    "command_exit_zero",
]


class AcceptanceCheck(BaseModel):
    kind: VerifierKind
    target: Optional[str] = None
    expected: Optional[str] = None
    code: Optional[str] = None
    min_val: Optional[float] = None
    max_val: Optional[float] = None
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    description: str = Field(default="")


class AcceptanceSpec(BaseModel):
    checks: list[AcceptanceCheck] = Field(default_factory=list)
    require_executable_check: bool = Field(default=False)
    allow_llm_critic_fallback: bool = Field(default=True)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, description="User directive for Ra.One 2.0")
    max_iterations: int = Field(default=5, ge=1, le=20)
    target_file: Optional[str] = Field(default=None)
    acceptance: Optional[AcceptanceSpec] = Field(default=None)
    budget_usd: Optional[float] = Field(default=None, ge=0.0)
    token_budget: Optional[int] = Field(default=None, ge=100)
    wall_clock_seconds: Optional[float] = Field(default=None, ge=1.0)
    allow_net: list[str] = Field(default_factory=list)
    allow_pins: list[int] = Field(default_factory=list)
    resume_run_id: Optional[str] = Field(default=None)


class ActorOutput(BaseModel):
    thought: str = Field(..., min_length=1, description="Concise tactical reasoning")
    plan: list[str] = Field(default_factory=list, description="Ordered execution steps")
    action: Literal[
        "run_python",
        "mutate_code",
        "audit_code",
        "respond",
        "web_search",
        "scrape_url",
        "research_topic",
        "promote_tool",
        "fs_read",
        "fs_write_workdir",
        "http_get",
        "gpio_write",
        "serial_send",
        "promote_tier_b",
        "security_scan",
        "replan",
        "blocked",
    ] = Field(..., description="Selected execution primitive")
    code: str = Field(default="", description="Python code or proposed file content")
    target_file: Optional[str] = Field(default=None, description="Target file for audit or mutation")
    query: Optional[str] = Field(default=None, description="Search/research query")
    url: Optional[str] = Field(default=None, description="Target URL for scraping or HTTP GET")
    tool_name: Optional[str] = Field(default=None, description="Reusable tool identifier for promote_tool")
    tool_description: Optional[str] = Field(default=None, description="Reusable tool summary")
    tool_args: dict[str, Any] = Field(default_factory=dict, description="Structured args for declared tools")
    step_check: Optional[str] = Field(default=None, description="Acceptance check for current step")
    proposed_verifier: Optional[AcceptanceCheck] = Field(default=None, description="Executable verifier proposed by Actor")
    hypothesis: Optional[str] = Field(default=None, description="Debugging hypothesis when recovering from a fault")
    predicted_observation: Optional[str] = Field(default=None, description="Expected verification observation")
    citations: list[dict[str, str]] = Field(default_factory=list, description="Grounded evidence citations")
    skill_name: Optional[str] = Field(default=None, description="Optional routed skill pack name")
    error_reason: Optional[str] = Field(default=None, description="Reason if action is blocked")
    response: str = Field(default="", description="Direct response when action is respond")


class CriticVerdict(BaseModel):
    approved: bool = Field(..., description="True only when output and execution are strictly verified")
    faults: list[str] = Field(default_factory=list, description="Exact list of detected faults")
    corrective_directive: str = Field(default="", description="Surgical fix instruction for Actor")

    @model_validator(mode="after")
    def validate_rejection_details(self) -> "CriticVerdict":
        cleaned_faults = [f.strip() for f in self.faults if f and f.strip()]
        self.faults = cleaned_faults
        self.corrective_directive = self.corrective_directive.strip()
        if not self.approved:
            if not self.faults:
                raise ValueError("Rejected CriticVerdict must list at least one fault.")
            if not self.corrective_directive:
                raise ValueError("Rejected CriticVerdict must provide a non-empty corrective_directive.")
        return self


class HydraProviderStatus(BaseModel):
    name: str
    tier: Literal["TIER_0", "TIER_1", "TIER_2", "TIER_3"]
    configured: bool
    healthy: bool
    model: str
    last_error: Optional[str] = None
    last_failure_category: Optional[str] = None
    last_latency_ms: Optional[float] = None
    daily_requests: int = 0
    daily_cap: int = 0
    capabilities: dict[str, Any] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    status: Literal["online", "degraded", "offline"]
    core: str = "RA.ONE 2.0 // H.A.R.T."
    version: str = Field(default=__version__)
    auth_required: bool = True
    active_tier: Literal["TIER_0", "TIER_1", "TIER_2", "TIER_3"]
    active_provider: Optional[str] = None
    uptime_seconds: float
    providers: list[HydraProviderStatus]
    episodic_memory: dict[str, Any]
    sandbox: dict[str, Any]
    offline_queue_depth: int
    web_engine: str = "ready"
    learned_tools: list[str] = Field(default_factory=list)
    learned_tools_count: int = 0
    knowledge_docs: int = 0
    knowledge_docs_count: int = 0
    snapshots_count: int = 0
    freellmapi: Literal["ready", "unreachable", "unconfigured"] = "unconfigured"
    freellmapi_models_available: int = 0
    last_routed_via: Optional[str] = None
    quarantined_rules_count: int = 0
    promoted_rules_count: int = 0
    active_runs_count: int = 0
