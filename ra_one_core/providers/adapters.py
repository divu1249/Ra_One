import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional


@dataclass
class ProviderAdapterResult:
    content: str
    tokens: int
    model: str
    remaining_requests: Optional[int] = None
    routed_via: Optional[str] = None
    fallback_attempts: Optional[str] = None


class ProviderAdapter(ABC):
    """Abstract adapter normalizing provider-specific request/response protocols."""

    kind: str = "base"

    @abstractmethod
    async def generate(
        self,
        *,
        secret: str,
        cfg: Any,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
        role: str = "actor",
        on_telemetry: Optional[Callable[[str, str], Awaitable[None]]] = None,
    ) -> ProviderAdapterResult:
        raise NotImplementedError


class GeminiAdapter(ProviderAdapter):
    kind = "gemini"

    def __init__(self, call_fn: Callable[..., Awaitable[tuple[str, int, str, Optional[int]]]]) -> None:
        self._call_fn = call_fn

    async def generate(
        self,
        *,
        secret: str,
        cfg: Any,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
        role: str = "actor",
        on_telemetry: Optional[Callable[[str, str], Awaitable[None]]] = None,
    ) -> ProviderAdapterResult:
        content, tokens, model, rem = await self._call_fn(
            secret, cfg, messages, json_mode, max_tokens=max_tokens, timeout_s=timeout_s
        )
        return ProviderAdapterResult(
            content=content,
            tokens=tokens,
            model=model,
            remaining_requests=rem,
        )


class OpenAICompatAdapter(ProviderAdapter):
    kind = "openai_compat"

    def __init__(self, call_fn: Callable[..., Awaitable[tuple[str, int, str, Optional[int]]]]) -> None:
        self._call_fn = call_fn

    async def generate(
        self,
        *,
        secret: str,
        cfg: Any,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
        role: str = "actor",
        on_telemetry: Optional[Callable[[str, str], Awaitable[None]]] = None,
    ) -> ProviderAdapterResult:
        content, tokens, model, rem = await self._call_fn(
            secret, cfg, messages, json_mode, max_tokens=max_tokens, timeout_s=timeout_s
        )
        return ProviderAdapterResult(
            content=content,
            tokens=tokens,
            model=model,
            remaining_requests=rem,
        )


class FreeLLMAPIAdapter(ProviderAdapter):
    kind = "freellmapi"

    def __init__(
        self,
        call_fn: Callable[..., Awaitable[tuple[str, int, str, Optional[str], Optional[str], Optional[int]]]],
    ) -> None:
        self._call_fn = call_fn

    async def generate(
        self,
        *,
        secret: str,
        cfg: Any,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
        role: str = "actor",
        on_telemetry: Optional[Callable[[str, str], Awaitable[None]]] = None,
    ) -> ProviderAdapterResult:
        content, tokens, model, routed_via, fallback_attempts, rem = await self._call_fn(
            secret,
            cfg,
            messages,
            role=role,
            max_tokens=max_tokens,
            timeout_s=timeout_s,
            on_telemetry=on_telemetry,
        )
        return ProviderAdapterResult(
            content=content,
            tokens=tokens,
            model=model,
            remaining_requests=rem,
            routed_via=routed_via,
            fallback_attempts=fallback_attempts,
        )


@dataclass
class ProviderTelemetryMetrics:
    name: str
    requests: int = 0
    successes: int = 0
    failures: int = 0
    failure_breakdown: dict[str, int] = field(default_factory=dict)
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    ewma_latency_ms: float = 0.0
    last_latency_ms: Optional[float] = None
    last_error: Optional[str] = None
    last_failure_category: Optional[str] = None


class ProviderMetricsCollector:
    """Thread/async-safe in-memory per-provider telemetry & cost aggregator."""

    def __init__(self, provider_names: Optional[list[str]] = None) -> None:
        self._metrics: dict[str, ProviderTelemetryMetrics] = {
            name: ProviderTelemetryMetrics(name=name) for name in (provider_names or [])
        }

    def _get(self, provider_name: str) -> ProviderTelemetryMetrics:
        if provider_name not in self._metrics:
            self._metrics[provider_name] = ProviderTelemetryMetrics(name=provider_name)
        return self._metrics[provider_name]

    def record_success(
        self,
        provider_name: str,
        latency_ms: float,
        tokens: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        m = self._get(provider_name)
        m.requests += 1
        m.successes += 1
        m.total_tokens += max(0, int(tokens))
        m.total_cost_usd = round(m.total_cost_usd + max(0.0, float(cost_usd)), 6)
        m.last_latency_ms = latency_ms
        m.ewma_latency_ms = latency_ms if m.ewma_latency_ms <= 0 else round(0.3 * latency_ms + 0.7 * m.ewma_latency_ms, 2)
        m.last_error = None
        m.last_failure_category = None

    def record_failure(self, provider_name: str, category: str, error_msg: str) -> None:
        m = self._get(provider_name)
        m.requests += 1
        m.failures += 1
        m.failure_breakdown[category] = int(m.failure_breakdown.get(category, 0)) + 1
        m.last_failure_category = category
        m.last_error = error_msg[:180]

    def summary(self) -> dict[str, Any]:
        providers: dict[str, dict[str, Any]] = {}
        total_req = 0
        total_ok = 0
        total_fail = 0
        total_tokens = 0
        total_cost = 0.0
        for name, m in self._metrics.items():
            total_req += m.requests
            total_ok += m.successes
            total_fail += m.failures
            total_tokens += m.total_tokens
            total_cost += m.total_cost_usd
            providers[name] = {
                "requests": m.requests,
                "successes": m.successes,
                "failures": m.failures,
                "failure_breakdown": dict(m.failure_breakdown),
                "total_tokens": m.total_tokens,
                "total_cost_usd": round(m.total_cost_usd, 6),
                "ewma_latency_ms": m.ewma_latency_ms,
                "last_latency_ms": m.last_latency_ms,
                "last_failure_category": m.last_failure_category,
                "last_error": m.last_error,
            }
        return {
            "totals": {
                "requests": total_req,
                "successes": total_ok,
                "failures": total_fail,
                "total_tokens": total_tokens,
                "total_cost_usd": round(total_cost, 6),
            },
            "providers": providers,
        }


class OfflineQueueWorker:
    """Replays queued Tier-3 offline tasks against an async runner without blocking the event loop."""

    def __init__(
        self,
        queue: Any,
        runner_fn: Callable[[str], Awaitable[dict[str, Any]]],
        max_attempts: int = 3,
        deadline_seconds: float = 60.0,
    ) -> None:
        self.queue = queue
        self.runner_fn = runner_fn
        self.max_attempts = max(1, int(max_attempts))
        self.deadline_seconds = max(1.0, float(deadline_seconds))

    async def process_once(self, limit: int = 10) -> dict[str, Any]:
        started = time.monotonic()
        pending = self.queue.list_pending(limit=max(1, int(limit)))
        results: list[dict[str, Any]] = []
        flushed = 0

        for item in pending:
            if (time.monotonic() - started) >= self.deadline_seconds:
                results.append({"id": int(item.get("id", 0)), "status": "deferred_timeout"})
                break
            item_id = int(item.get("id", 0))
            task_text = str(item.get("task", ""))
            if not task_text:
                continue
            try:
                outcome_res = await self.runner_fn(task_text)
                status = str(outcome_res.get("status", ""))
                outcome = str(outcome_res.get("outcome", ""))
                if status in ("verified", "approved") or outcome == "done":
                    self.queue.mark_flushed(item_id)
                    flushed += 1
                    results.append({"id": item_id, "status": "verified"})
                else:
                    reason = str(
                        outcome_res.get("halt_reason")
                        or outcome_res.get("critique")
                        or outcome_res.get("traceback")
                        or status
                        or outcome
                        or "unverified"
                    )
                    next_q = self.queue.record_attempt(item_id, reason, max_attempts=self.max_attempts)
                    results.append({"id": item_id, "status": status or outcome or "failed", "queue_status": next_q})
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                is_req_err = type(exc).__name__ == "RequestLevelError"
                cap = 1 if is_req_err else self.max_attempts
                next_q = self.queue.record_attempt(
                    item_id,
                    f"{type(exc).__name__}: {exc}",
                    max_attempts=cap,
                )
                results.append(
                    {
                        "id": item_id,
                        "status": "request_error" if is_req_err else "failed",
                        "queue_status": next_q,
                        "error": str(exc)[:200],
                    }
                )

        return {"flushed": flushed, "processed": len(results), "results": results}
