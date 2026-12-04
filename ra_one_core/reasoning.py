import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Optional


ReasoningMode = Literal["fast_path", "deliberate_path"]

_DELIBERATE_KEYWORDS = (
    "architect",
    "audit",
    "benchmark",
    "build",
    "debug",
    "design",
    "diagnose",
    "migrate",
    "multi-step",
    "optimize",
    "refactor",
    "research",
    "security",
    "synthesize",
    "verify",
)


def classify_task_complexity(
    task: str,
    acceptance: Optional[dict[str, Any]] = None,
    max_iterations: int = 5,
    prior_failures: int = 0,
) -> ReasoningMode:
    """Deterministic complexity router choosing fast_path vs deliberate_path."""
    text = (task or "").strip().lower()
    if prior_failures > 0 or max_iterations > 5:
        return "deliberate_path"
    checks = acceptance.get("checks", []) if isinstance(acceptance, dict) else []
    if len(checks) >= 2:
        return "deliberate_path"
    if len(text) >= 140:
        return "deliberate_path"
    if any(kw in text for kw in _DELIBERATE_KEYWORDS):
        return "deliberate_path"
    if len(re.findall(r"\b(and|then|after|before|also)\b", text)) >= 2:
        return "deliberate_path"
    return "fast_path"


@dataclass
class PlanStep:
    step_id: str
    description: str
    action: str
    check: str
    status: Literal["pending", "in_progress", "passed", "failed", "skipped"] = "pending"
    dependencies: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.description.strip():
            raise ValueError("PlanStep.description must be non-empty.")
        if not self.check.strip():
            raise ValueError(f"PlanStep '{self.step_id}' requires a machine-checkable 'check' criterion.")


@dataclass
class PlanOption:
    option_id: str
    summary: str
    pros: list[str] = field(default_factory=list)
    cons: list[str] = field(default_factory=list)
    pre_mortem_failures: list[str] = field(default_factory=list)
    risk_score: float = 0.5
    cost_score: float = 0.5
    selected: bool = False


def select_best_option(
    options: list[PlanOption],
    require_pre_mortem: bool = True,
) -> PlanOption:
    """Compare candidate plan options with pre-mortem failure modes and pick lowest risk+cost."""
    if not options:
        raise ValueError("At least one PlanOption is required.")
    if require_pre_mortem:
        for opt in options:
            if not opt.pre_mortem_failures:
                raise ValueError(f"PlanOption '{opt.option_id}' requires pre_mortem_failures analysis.")

    ranked = sorted(
        options,
        key=lambda o: (round(float(o.risk_score) + float(o.cost_score), 6), len(o.cons), o.option_id),
    )
    winner = ranked[0]
    for opt in options:
        opt.selected = opt.option_id == winner.option_id
    return winner


@dataclass
class StepPlan:
    goal: str
    mode: ReasoningMode = "fast_path"
    steps: list[PlanStep] = field(default_factory=list)
    current_index: int = 0
    replan_count: int = 0
    max_replans: int = 2
    options: list[PlanOption] = field(default_factory=list)
    replan_reasons: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.steps:
            raise ValueError("StepPlan requires at least one PlanStep.")
        seen_ids: set[str] = set()
        for step in self.steps:
            if step.step_id in seen_ids:
                raise ValueError(f"Duplicate step_id '{step.step_id}'.")
            seen_ids.add(step.step_id)

    @property
    def current_step(self) -> Optional[PlanStep]:
        if 0 <= self.current_index < len(self.steps):
            return self.steps[self.current_index]
        return None

    def mark_current_passed(self) -> Optional[PlanStep]:
        cur = self.current_step
        if cur is None:
            return None
        cur.status = "passed"
        self.current_index += 1
        return self.current_step

    def can_replan(self) -> bool:
        return self.replan_count < max(0, self.max_replans)

    def replan(self, reason: str, new_steps: list[PlanStep]) -> "StepPlan":
        if not self.can_replan():
            raise RuntimeError(f"Bounded replanning limit ({self.max_replans}) exhausted.")
        if not new_steps:
            raise ValueError("Replan requires at least one replacement PlanStep.")
        self.steps = list(new_steps)
        self.current_index = 0
        self.replan_count += 1
        self.replan_reasons.append(reason[:240])
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "mode": self.mode,
            "current_index": self.current_index,
            "replan_count": self.replan_count,
            "max_replans": self.max_replans,
            "replan_reasons": list(self.replan_reasons),
            "steps": [
                {
                    "step_id": s.step_id,
                    "description": s.description,
                    "action": s.action,
                    "check": s.check,
                    "status": s.status,
                    "dependencies": list(s.dependencies),
                }
                for s in self.steps
            ],
            "options": [
                {
                    "option_id": o.option_id,
                    "summary": o.summary,
                    "pre_mortem_failures": list(o.pre_mortem_failures),
                    "risk_score": o.risk_score,
                    "cost_score": o.cost_score,
                    "selected": o.selected,
                }
                for o in self.options
            ],
        }


@dataclass
class HypothesisEntry:
    iteration: int
    hypothesis: str
    predicted_observation: str
    actual_observation: str = ""
    belief_updated: str = ""
    confirmed: Optional[bool] = None
    signature: str = ""

    def __post_init__(self) -> None:
        if not self.hypothesis.strip():
            raise ValueError("Hypothesis must be non-empty.")
        if not self.predicted_observation.strip():
            raise ValueError("predicted_observation must be non-empty.")
        if not self.signature:
            self.signature = hashlib.sha256(self.hypothesis.strip().encode("utf-8")).hexdigest()[:12]


class HypothesisLog:
    """Hypothesis -> observation -> belief update log preventing blind retry loops."""

    def __init__(self, entries: Optional[list[dict[str, Any]]] = None) -> None:
        self._entries: list[HypothesisEntry] = []
        for item in entries or []:
            if isinstance(item, dict) and item.get("hypothesis") and item.get("predicted_observation"):
                self._entries.append(
                    HypothesisEntry(
                        iteration=int(item.get("iteration", 0)),
                        hypothesis=str(item["hypothesis"]),
                        predicted_observation=str(item["predicted_observation"]),
                        actual_observation=str(item.get("actual_observation", "")),
                        belief_updated=str(item.get("belief_updated", "")),
                        confirmed=item.get("confirmed"),
                        signature=str(item.get("signature", "")),
                    )
                )

    def propose(self, iteration: int, hypothesis: str, predicted_observation: str) -> HypothesisEntry:
        entry = HypothesisEntry(
            iteration=iteration,
            hypothesis=hypothesis.strip(),
            predicted_observation=predicted_observation.strip(),
        )
        self._entries.append(entry)
        return entry

    def record_observation(self, actual_observation: str, confirmed: bool, belief_updated: str) -> Optional[HypothesisEntry]:
        if not self._entries:
            return None
        latest = self._entries[-1]
        latest.actual_observation = actual_observation[:500]
        latest.confirmed = bool(confirmed)
        latest.belief_updated = belief_updated[:400]
        return latest

    def is_repeated_refuted_hypothesis(self, hypothesis: str) -> bool:
        sig = hashlib.sha256(hypothesis.strip().encode("utf-8")).hexdigest()[:12]
        return any(e.signature == sig and e.confirmed is False for e in self._entries)

    def to_list(self) -> list[dict[str, Any]]:
        return [
            {
                "iteration": e.iteration,
                "hypothesis": e.hypothesis,
                "predicted_observation": e.predicted_observation,
                "actual_observation": e.actual_observation,
                "belief_updated": e.belief_updated,
                "confirmed": e.confirmed,
                "signature": e.signature,
            }
            for e in self._entries
        ]


def build_default_step_plan(task: str, steps_text: list[str], action: str = "run_python", mode: ReasoningMode = "fast_path") -> StepPlan:
    raw = [s.strip() for s in steps_text if s and s.strip()]
    if not raw:
        raw = [f"Execute and verify objective: {task[:120]}"]
    plan_steps = [
        PlanStep(
            step_id=f"step_{idx + 1}",
            description=desc,
            action=action or "run_python",
            check=f"deterministic_verify:{idx + 1}",
            status="in_progress" if idx == 0 else "pending",
        )
        for idx, desc in enumerate(raw[:8])
    ]
    return StepPlan(goal=task[:200], mode=mode, steps=plan_steps)
