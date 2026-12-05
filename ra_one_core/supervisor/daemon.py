import json
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from hardware_watchdog import cut_actuators
from supervisor.engine import Supervisor, verify_signed_command


@dataclass
class RestartPolicy:
    max_restarts: int = 3
    base_backoff_seconds: float = 0.5
    max_backoff_seconds: float = 30.0
    restart_window_seconds: float = 120.0
    backoff_multiplier: float = 2.0

    def backoff_for_attempt(self, restart_number: int) -> float:
        exp = max(0, restart_number - 1)
        delay = self.base_backoff_seconds * (self.backoff_multiplier ** exp)
        return min(self.max_backoff_seconds, max(0.0, delay))


class SupervisorDaemon:
    """Supervises a managed runtime process with bounded exponential restart backoff and kill-switch circuit breaking."""

    def __init__(
        self,
        supervisor: Supervisor,
        restart_policy: Optional[RestartPolicy] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.supervisor = supervisor
        self.policy = restart_policy or RestartPolicy()
        self._sleep = sleep_fn or time.sleep

    def _has_valid_reset_command(self) -> bool:
        path = self.supervisor.config.reset_cmd_path()
        if not os.path.exists(path):
            return False
        try:
            with open(path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            return verify_signed_command(
                payload,
                "RESET",
                self.supervisor._secret,
                max_age_seconds=self.supervisor.config.max_command_age_seconds,
                max_future_skew_seconds=self.supervisor.config.max_future_skew_seconds,
                nonce_store_path=self.supervisor.config.nonces_path(),
                consume_nonce=True,
            )
        except Exception:
            return False

    def run(
        self,
        cmd: list[str],
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        user: Optional[str] = None,
        health_check_fn: Optional[Callable[[], bool]] = None,
    ) -> dict[str, Any]:
        restarts = 0
        crash_timestamps: list[float] = []
        started = time.time()

        while True:
            if self.supervisor.is_kill_latched() is not None:
                self.supervisor.check_and_apply_reset()
            latch = self.supervisor.is_kill_latched()
            if latch is not None:
                act_res = cut_actuators(controller=self.supervisor.actuators, watchdog=self.supervisor.watchdog)
                out = {
                    "killed": True,
                    "reset_required": True,
                    "circuit_breaker": False,
                    "outcome": "killed",
                    "exit_code": 4,
                    "restarts": restarts,
                    "reason": str(latch.get("reason") or "kill_latched"),
                    "actuators": act_res,
                }
                self.supervisor.append_event("daemon_halted_latched", out)
                return out

            pre_trigger = self.supervisor.check_triggers(started, health_check_fn=None)
            if pre_trigger is not None and not pre_trigger.startswith("dead_man_lease_expired"):
                act_res = cut_actuators(controller=self.supervisor.actuators, watchdog=self.supervisor.watchdog)
                out = {
                    "killed": True,
                    "circuit_breaker": False,
                    "outcome": "killed",
                    "exit_code": 4,
                    "restarts": restarts,
                    "reason": pre_trigger,
                    "actuators": act_res,
                }
                self.supervisor.append_event("daemon_halted_prelaunch", out)
                return out

            res = self.supervisor.supervise_command(
                cmd=cmd,
                cwd=cwd,
                env=env,
                user=user,
                health_check_fn=health_check_fn,
            )

            if res.get("killed"):
                out = {
                    **res,
                    "circuit_breaker": False,
                    "outcome": "killed",
                    "exit_code": 4,
                    "restarts": restarts,
                }
                self.supervisor.append_event("daemon_halted_on_kill", {"reason": res.get("reason"), "restarts": restarts})
                return out

            if self._has_valid_reset_command():
                rollback_res = (
                    self.supervisor.release_manager.rollback_to_last_known_good(quarantine_tainted=True)
                    if self.supervisor.release_manager is not None
                    else None
                )
                act_res = cut_actuators(controller=self.supervisor.actuators, watchdog=self.supervisor.watchdog)
                self.supervisor.consume_reset_command()
                out = {
                    "killed": True,
                    "circuit_breaker": False,
                    "outcome": "killed",
                    "exit_code": 4,
                    "restarts": restarts,
                    "reason": "signed_reset",
                    "reset": rollback_res,
                    "actuators": act_res,
                }
                self.supervisor.append_event("daemon_halted_on_reset", {"restarts": restarts, "reset": rollback_res})
                return out

            child_rc = int(res.get("exit_code", 1))
            if child_rc == 0:
                out = {
                    "killed": False,
                    "circuit_breaker": False,
                    "outcome": "done",
                    "exit_code": 0,
                    "restarts": restarts,
                    "reason": "child_exited_cleanly",
                }
                self.supervisor.append_event("daemon_completed", out)
                return out

            now = time.time()
            window_start = now - self.policy.restart_window_seconds
            crash_timestamps = [t for t in crash_timestamps if t >= window_start]
            crash_timestamps.append(now)

            if len(crash_timestamps) > self.policy.max_restarts:
                act_res = cut_actuators(controller=self.supervisor.actuators, watchdog=self.supervisor.watchdog)
                reason = f"max_restarts_exceeded:{self.policy.max_restarts}"
                out = {
                    "killed": True,
                    "circuit_breaker": True,
                    "outcome": "killed",
                    "exit_code": 4,
                    "restarts": restarts,
                    "last_exit_code": child_rc,
                    "reason": reason,
                    "actuators": act_res,
                }
                self.supervisor._record_status({**out, "ts": now})
                self.supervisor.append_event("daemon_circuit_breaker_tripped", out)
                return out

            restarts += 1
            delay = self.policy.backoff_for_attempt(restarts)
            self.supervisor.append_event(
                "daemon_restarting_child",
                {"attempt": restarts, "last_exit_code": child_rc, "backoff_seconds": delay},
            )
            if delay > 0:
                self._sleep(delay)
