import time
from dataclasses import dataclass, field
from typing import Any, Optional

from audit_log import AuditLogger
from hydra_router import HydraRouter
from mutation_engine import MutationEngine


@dataclass
class HealthSignal:
    error_rate: float
    avg_latency_ms: float
    degraded_providers: list[str]
    auth_disabled_providers: list[str]
    cooling_providers: list[str]
    audit_chain_valid: bool
    remediations_recommended: list[str] = field(default_factory=list)


class SelfHealingEngine:
    """Pillar 5 live health monitor and Tier A/B-bounded self-healing engine."""

    def __init__(
        self,
        router: HydraRouter,
        mutation_engine: Optional[MutationEngine] = None,
        audit_logger: Optional[AuditLogger] = None,
        error_rate_threshold: float = 0.5,
        latency_threshold_ms: float = 10000.0,
    ) -> None:
        self.router = router
        self.mutation_engine = mutation_engine or MutationEngine()
        self.audit_logger = audit_logger
        self.error_rate_threshold = float(error_rate_threshold)
        self.latency_threshold_ms = float(latency_threshold_ms)

    def inspect_health(self) -> HealthSignal:
        metrics = self.router.get_metrics_summary()
        prov_map = metrics.get("providers", {}) if isinstance(metrics, dict) else {}
        total_calls = 0
        total_failures = 0
        lat_values: list[float] = []
        degraded: list[str] = []
        auth_disabled: list[str] = []
        cooling: list[str] = []
        recs: list[str] = []
        now = self.router._now_fn()

        for cfg in self.router.provider_configs:
            st = self.router.states[cfg.name]
            p_m = prov_map.get(cfg.name, {})
            succ = int(p_m.get("successes", 0))
            fail = int(p_m.get("failures", 0))
            calls = succ + fail
            total_calls += calls
            total_failures += fail
            if st.ewma_latency_ms > 0:
                lat_values.append(st.ewma_latency_ms)
            if st.disabled_reason:
                auth_disabled.append(cfg.name)
            elif st.cooldown_until > now:
                cooling.append(cfg.name)
            if calls >= 2 and (fail / max(1, calls)) >= self.error_rate_threshold:
                degraded.append(cfg.name)
            elif st.ewma_latency_ms >= self.latency_threshold_ms:
                degraded.append(cfg.name)

        audit_valid = True
        if self.audit_logger is not None and os_path_exists(self.audit_logger.log_path):
            audit_valid = bool(self.audit_logger.verify_chain().get("ok"))

        err_rate = round(total_failures / max(1, total_calls), 4) if total_calls > 0 else 0.0
        avg_lat = round(sum(lat_values) / len(lat_values), 2) if lat_values else 0.0

        if cooling:
            recs.append(f"clear_expired_cooldowns:{','.join(cooling)}")
        if degraded:
            recs.append(f"rotate_away_from:{','.join(degraded)}")
        if auth_disabled:
            recs.append(f"reprobe_auth:{','.join(auth_disabled)}")
        if not audit_valid:
            recs.append("quarantine_corrupt_audit_chain")

        return HealthSignal(
            error_rate=err_rate,
            avg_latency_ms=avg_lat,
            degraded_providers=degraded,
            auth_disabled_providers=auth_disabled,
            cooling_providers=cooling,
            audit_chain_valid=audit_valid,
            remediations_recommended=recs,
        )

    def heal_transient_providers(self, force_clear_cooldowns: bool = False) -> dict[str, Any]:
        """Reset expired or recoverable cooldowns/auth flags cleanly and log remediation."""
        now = self.router._now_fn()
        cleared: list[str] = []
        reprobed: list[str] = []
        for cfg in self.router.provider_configs:
            st = self.router.states[cfg.name]
            if st.cooldown_until > 0 and (force_clear_cooldowns or st.cooldown_until <= now):
                st.cooldown_until = 0.0
                st.fail_streak = max(0, st.fail_streak - 1)
                cleared.append(cfg.name)
            if st.disabled_reason and st.disabled_at is not None:
                if (now - st.disabled_at) >= self.router.auth_reprobe_seconds:
                    st.disabled_reason = None
                    st.disabled_at = None
                    reprobed.append(cfg.name)

        if self.audit_logger is not None and (cleared or reprobed):
            self.audit_logger.append(
                event_type="self_heal",
                actor="self_healing_engine",
                action="heal_transient_providers",
                details={"cleared_cooldowns": cleared, "reprobed_auth": reprobed},
                outcome="ok",
            )
        return {"ok": True, "cleared_cooldowns": cleared, "reprobed_auth": reprobed, "ts": time.time()}

    def propose_tier_repair(
        self,
        target_file: str,
        new_code: str,
        test_code: str = "",
    ) -> dict[str, Any]:
        """Attempt Tier-A or Tier-B self-repair ONLY within MutationEngine Tier boundaries (Tier C strictly denied)."""
        tier = self.mutation_engine.classify_tier(target_file)
        if tier == "C":
            res = {
                "ok": False,
                "tier": "C",
                "blocked": True,
                "error": f"TIER_C IMMUTABLE LOCK: Self-healing cannot modify kernel file '{target_file}'.",
            }
            if self.audit_logger is not None:
                self.audit_logger.append(
                    event_type="self_heal",
                    actor="self_healing_engine",
                    action="tier_c_blocked",
                    details={"target_file": target_file},
                    outcome="denied",
                )
            return res

        if tier == "B":
            staged = self.mutation_engine.stage_tier_b_candidate(
                target_file=target_file,
                new_code=new_code,
                canary_code=test_code or None,
            )
            if self.audit_logger is not None:
                self.audit_logger.append(
                    event_type="self_heal",
                    actor="self_healing_engine",
                    action="stage_tier_b_repair",
                    details={"target_file": target_file, "ok": staged.get("ok"), "mutation_id": staged.get("mutation_id")},
                    outcome="ok" if staged.get("ok") else "error",
                )
            return {**staged, "tier": "B"}

        staged_a = self.mutation_engine.stage_and_verify(target_file=target_file, new_code=new_code, test_code=test_code)
        if self.audit_logger is not None:
            self.audit_logger.append(
                event_type="self_heal",
                actor="self_healing_engine",
                action="stage_tier_a_repair",
                details={"target_file": target_file, "passed": staged_a.get("passed"), "mutation_id": staged_a.get("mutation_id")},
                outcome="ok" if staged_a.get("passed") else "error",
            )
        return {"ok": bool(staged_a.get("passed")), "tier": "A", **staged_a}


def os_path_exists(path: str) -> bool:
    import os

    return os.path.exists(path)
