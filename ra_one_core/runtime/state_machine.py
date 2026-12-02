import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class TaskLifecycleState(str, Enum):
    CREATED = "CREATED"
    PLANNING = "PLANNING"
    POLICY_CHECK = "POLICY_CHECK"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    RECORDING = "RECORDING"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    KILLED = "KILLED"


TERMINAL_STATES: frozenset[TaskLifecycleState] = frozenset(
    {
        TaskLifecycleState.COMPLETED,
        TaskLifecycleState.BLOCKED,
        TaskLifecycleState.FAILED,
        TaskLifecycleState.CANCELLED,
        TaskLifecycleState.KILLED,
    }
)

ALLOWED_TRANSITIONS: dict[TaskLifecycleState, frozenset[TaskLifecycleState]] = {
    TaskLifecycleState.CREATED: frozenset(
        {
            TaskLifecycleState.PLANNING,
            TaskLifecycleState.BLOCKED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.PLANNING: frozenset(
        {
            TaskLifecycleState.POLICY_CHECK,
            TaskLifecycleState.VERIFYING,
            TaskLifecycleState.BLOCKED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.POLICY_CHECK: frozenset(
        {
            TaskLifecycleState.EXECUTING,
            TaskLifecycleState.PLANNING,  # resume or replan fallback
            TaskLifecycleState.BLOCKED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.EXECUTING: frozenset(
        {
            TaskLifecycleState.PLANNING,  # multi-step info gathering (web_search/replan)
            TaskLifecycleState.VERIFYING,
            TaskLifecycleState.BLOCKED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.VERIFYING: frozenset(
        {
            TaskLifecycleState.PLANNING,  # self-healing retry loop
            TaskLifecycleState.RECORDING,
            TaskLifecycleState.BLOCKED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.RECORDING: frozenset(
        {
            TaskLifecycleState.COMPLETED,
            TaskLifecycleState.FAILED,
            TaskLifecycleState.CANCELLED,
            TaskLifecycleState.KILLED,
        }
    ),
    TaskLifecycleState.COMPLETED: frozenset(),
    TaskLifecycleState.BLOCKED: frozenset(),
    TaskLifecycleState.FAILED: frozenset(),
    TaskLifecycleState.CANCELLED: frozenset(),
    TaskLifecycleState.KILLED: frozenset(),
}


class InvalidStateTransitionError(RuntimeError):
    """Raised when attempting an illegal task lifecycle transition."""


@dataclass
class StateTransitionRecord:
    from_state: str
    to_state: str
    reason: str
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, object]:
        return {
            "from": self.from_state,
            "to": self.to_state,
            "reason": self.reason,
            "ts": self.ts,
        }


class TaskStateTracker:
    """Deterministic finite-state machine tracking an autonomous run's lifecycle and budget limits."""

    def __init__(
        self,
        run_id: str,
        initial_state: TaskLifecycleState = TaskLifecycleState.CREATED,
        history: Optional[list[dict[str, object]]] = None,
    ) -> None:
        self.run_id = run_id
        self.state: TaskLifecycleState = initial_state
        self.history: list[dict[str, object]] = list(history or [])

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def can_transition(self, target: TaskLifecycleState) -> bool:
        if target == self.state and target not in TERMINAL_STATES:
            return True
        return target in ALLOWED_TRANSITIONS.get(self.state, frozenset())

    def transition(self, target: TaskLifecycleState, reason: str = "") -> TaskLifecycleState:
        if target == self.state and target not in TERMINAL_STATES:
            return self.state
        if not self.can_transition(target):
            raise InvalidStateTransitionError(
                f"Illegal transition for run '{self.run_id}': {self.state.value} -> {target.value} ({reason})"
            )
        rec = StateTransitionRecord(
            from_state=self.state.value,
            to_state=target.value,
            reason=reason[:200],
        )
        self.history.append(rec.to_dict())
        self.state = target
        return self.state

    def to_outcome(self) -> str:
        if self.state == TaskLifecycleState.COMPLETED:
            return "done"
        if self.state == TaskLifecycleState.BLOCKED:
            return "blocked"
        if self.state == TaskLifecycleState.CANCELLED:
            return "cancelled"
        if self.state == TaskLifecycleState.KILLED:
            return "killed"
        if self.state == TaskLifecycleState.FAILED:
            return "failed"
        return "blocked"
