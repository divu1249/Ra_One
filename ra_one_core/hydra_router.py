import asyncio
import contextlib
import datetime
import email.utils
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal, Optional
from urllib.parse import urlparse

import httpx

from providers.adapters import (
    FreeLLMAPIAdapter,
    GeminiAdapter,
    OpenAICompatAdapter,
    ProviderAdapter,
    ProviderMetricsCollector,
)
from schemas import HydraProviderStatus
from token_optimizer import SkillCostTracker


logger = logging.getLogger("ra_one.hydra")


TelemetryCallback = Callable[[str, str], Awaitable[None]]
RoutingRole = Literal["actor", "critic", "fast"]
SensitivityLevel = Literal["standard", "secret"]

RATE_LIMIT_TEXT_RE = re.compile(r"\bHTTP\s+429\b|rate[_\s-]?limit|quota_exceeded|too many requests", re.IGNORECASE)


class EmptyCompletionError(RuntimeError):
    """Raised when a provider returns empty or safety-blocked output."""


class TruncatedOutputError(RuntimeError):
    """Raised when a provider truncates generation due to token limit."""


class RequestLevelError(RuntimeError):
    """Raised on non-auth HTTP 400 client/schema errors (should not penalize provider health)."""

    def __init__(self, message: str, *, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ProviderHTTPStatusError(RuntimeError):
    """Raised on provider HTTP rate-limit, transient, or endpoint status errors."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


class ProviderAuthError(RuntimeError):
    """Raised on HTTP 401/403 authentication or authorization failure."""


class BillingExhaustedError(RuntimeError):
    """Raised on HTTP 402 billing/credit exhaustion."""


class GatewayBudgetExhaustedError(RuntimeError):
    """Raised when provider-gateway token or USD ceiling is reached independently of AgentState."""


@dataclass
class ProviderCapabilities:
    supports_json_mode: bool = True
    supports_tool_calls: bool = True
    supports_code_blocks: bool = True
    max_output_tokens: int = 8192
    context_window: int = 128000
    strip_think_tags: bool = False
    allows_secrets: bool = True
    cost_per_1k_tokens_usd: float = 0.0005


@dataclass
class ProviderConfig:
    name: str
    tier: str
    model: str
    env_key: str
    endpoint: str
    kind: str  # "gemini" | "openai_compat" | "freellmapi"
    fallback_env_keys: tuple[str, ...] = ()
    capabilities: ProviderCapabilities = field(default_factory=ProviderCapabilities)


@dataclass
class ProviderState:
    cooldown_until: float = 0.0
    fail_streak: int = 0
    ewma_latency_ms: float = 0.0
    remaining_requests: Optional[int] = None
    disabled_reason: Optional[str] = None
    disabled_at: Optional[float] = None
    last_error: Optional[str] = None
    last_failure_category: Optional[str] = None
    last_latency_ms: Optional[float] = None
    daily_requests: int = 0
    daily_date: str = ""


class LowBandwidthRelayTransport(ABC):
    """Tier 2 abstract interface for low-bandwidth text-only relays (e.g. LoRa/edge-server)."""

    @abstractmethod
    async def transmit_compact(self, prompt_summary: str) -> Optional[str]:
        raise NotImplementedError


class DefaultNullRelay(LowBandwidthRelayTransport):
    async def transmit_compact(self, prompt_summary: str) -> Optional[str]:
        return None


class OfflineTaskQueue:
    """Tier 3 persistent SQLite queue recording tasks when all inference tiers are unreachable."""

    def __init__(self, db_path: str = "data/ra_one_offline_queue.db") -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS offline_tasks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        status TEXT NOT NULL DEFAULT 'queued',
                        attempts INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                cols = {row[1] for row in conn.execute("PRAGMA table_info(offline_tasks)").fetchall()}
                if "attempts" not in cols:
                    conn.execute("ALTER TABLE offline_tasks ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
                if "next_attempt_at" not in cols:
                    conn.execute("ALTER TABLE offline_tasks ADD COLUMN next_attempt_at REAL NOT NULL DEFAULT 0.0")

    def enqueue(self, task: str, reason: str, delay_seconds: float = 0.0) -> int:
        now = time.time()
        next_at = now + max(0.0, float(delay_seconds))
        with contextlib.closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "INSERT INTO offline_tasks (task, reason, created_at, status, attempts, next_attempt_at) VALUES (?, ?, ?, 'queued', 0, ?)",
                    (task, reason, now, next_at),
                )
                return int(cur.lastrowid or 0)

    def pending_count(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM offline_tasks WHERE status = 'queued'").fetchone()
            return int(row[0]) if row else 0

    def list_pending(self, limit: int = 100, ready_only: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        with contextlib.closing(self._connect()) as conn:
            if ready_only:
                rows = conn.execute(
                    """
                    SELECT id, task, reason, created_at, status, attempts, next_attempt_at
                    FROM offline_tasks
                    WHERE status = 'queued' AND next_attempt_at <= ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (now, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, task, reason, created_at, status, attempts, next_attempt_at
                    FROM offline_tasks
                    WHERE status = 'queued'
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [
                {
                    "id": r[0],
                    "task": r[1],
                    "reason": r[2],
                    "created_at": r[3],
                    "status": r[4],
                    "attempts": r[5],
                    "next_attempt_at": r[6],
                }
                for r in rows
            ]

    def list_dead_letter(self, limit: int = 100) -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, task, reason, created_at, status, attempts, next_attempt_at
                FROM offline_tasks
                WHERE status = 'dead_letter'
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "id": r[0],
                    "task": r[1],
                    "reason": r[2],
                    "created_at": r[3],
                    "status": r[4],
                    "attempts": r[5],
                    "next_attempt_at": r[6],
                }
                for r in rows
            ]

    def requeue_dead_letter(self, task_id: int) -> bool:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "UPDATE offline_tasks SET status = 'queued', attempts = 0, next_attempt_at = ? WHERE id = ? AND status = 'dead_letter'",
                    (time.time(), task_id),
                )
                return cur.rowcount > 0

    def mark_flushed(self, task_id: int) -> None:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute("UPDATE offline_tasks SET status = 'flushed' WHERE id = ?", (task_id,))

    def record_attempt(self, task_id: int, error_reason: str, max_attempts: int = 3, backoff_seconds: Optional[float] = None) -> str:
        with contextlib.closing(self._connect()) as conn:
            with conn:
                row = conn.execute("SELECT attempts FROM offline_tasks WHERE id = ?", (task_id,)).fetchone()
                next_attempts = (int(row[0]) if row else 0) + 1
                next_status = "dead_letter" if next_attempts >= max(1, max_attempts) else "queued"
                delay = (2.0 ** min(next_attempts, 5)) if backoff_seconds is None else max(0.0, float(backoff_seconds))
                next_at = time.time() + delay
                conn.execute(
                    "UPDATE offline_tasks SET attempts = ?, reason = ?, status = ?, next_attempt_at = ? WHERE id = ?",
                    (next_attempts, error_reason[:400], next_status, next_at, task_id),
                )
                return next_status


@dataclass
class HydraCompletion:
    content: str
    provider: str
    model: str
    tier: str
    latency_ms: float
    tokens_estimated: int
    routed_via: Optional[str] = None
    fallback_attempts: Optional[str] = None
    cost_usd_estimated: float = 0.0


def normalize_freellmapi_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    cleaned = re.sub(r"/(?:chat/completions|models)$", "", cleaned, flags=re.IGNORECASE).rstrip("/")
    if not cleaned.lower().endswith("/v1"):
        cleaned = f"{cleaned}/v1"
    return cleaned


def is_html_response(content_type: str, raw_body: str) -> bool:
    ct = content_type.lower()
    trimmed = raw_body.lstrip()
    return "text/html" in ct or "application/xhtml" in ct or trimmed.startswith("<")


def _format_response_snippet(raw_body: str) -> str:
    return " ".join(raw_body.split())[:120]


def resolve_freellmapi_model(role: RoutingRole = "actor") -> str:
    if role == "critic":
        return os.getenv("FREELLMAPI_MODEL_CRITIC", "").strip() or "auto:smart"
    if role == "fast":
        return os.getenv("FREELLMAPI_MODEL_FAST", "").strip() or "auto:fast"
    return os.getenv("FREELLMAPI_MODEL_ACTOR", "").strip() or "auto:coding"


def strip_reasoning_think_tags(text: str) -> str:
    cleaned = re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.IGNORECASE)
    return cleaned.strip()


def parse_retry_after_seconds(headers: httpx.Headers | dict[str, str]) -> Optional[float]:
    raw = None
    for k, v in headers.items():
        if k.lower() == "retry-after":
            raw = str(v).strip()
            break
    if not raw:
        return None
    with contextlib.suppress(ValueError):
        secs = float(raw)
        if secs >= 0:
            return min(300.0, secs)
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        delta = dt.timestamp() - time.time()
        return max(0.0, min(300.0, delta))
    except (TypeError, ValueError, OverflowError):
        return None


def parse_remaining_requests(headers: httpx.Headers | dict[str, str]) -> Optional[int]:
    for key in ("x-ratelimit-remaining-requests", "x-ratelimit-remaining", "x-rate-limit-remaining"):
        for k, v in headers.items():
            if k.lower() == key:
                try:
                    return max(0, int(str(v).strip()))
                except ValueError:
                    return None
    return None


class HydraRouter:
    """Resilient multi-provider router with health scoring, cooldowns, concurrency semaphores, and failover."""

    def __init__(
        self,
        relay: Optional[LowBandwidthRelayTransport] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        queue: Optional[OfflineTaskQueue] = None,
    ) -> None:
        self.relay = relay or DefaultNullRelay()
        self.queue = queue or OfflineTaskQueue()
        self._now_fn = clock_fn or time.monotonic
        self.timeout_seconds = float(os.getenv("HYDRA_PROVIDER_TIMEOUT_SECONDS", "25"))
        self.global_deadline_seconds = float(os.getenv("HYDRA_DEADLINE_SECONDS", "45"))
        self.freellmapi_timeout_seconds = float(os.getenv("FREELLMAPI_TIMEOUT_SECONDS", "35"))
        self.freellmapi_cold_start_delay = 3.0
        self.models_cache_ttl_seconds = 300.0
        self.auth_reprobe_seconds = float(os.getenv("HYDRA_AUTH_REPROBE_SECONDS", "300"))
        self.max_cooldown_wait_seconds = float(os.getenv("HYDRA_MAX_COOLDOWN_WAIT_SECONDS", "15"))
        self.provider_max_concurrency = max(1, int(os.getenv("HYDRA_PROVIDER_MAX_CONCURRENCY", "4")))
        self.semaphore_wait_seconds = max(0.1, float(os.getenv("HYDRA_SEMAPHORE_WAIT_SECONDS", "5.0")))
        self.provider_daily_cap = max(0, int(os.getenv("HYDRA_DAILY_CAP", "0")))  # 0 = unlimited tracking only

        gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        groq_model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile").strip() or "llama-3.3-70b-versatile"
        deepseek_model = os.getenv("DEEPSEEK_MODEL", "deepseek-chat").strip() or "deepseek-chat"
        openrouter_model = os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct").strip() or "meta-llama/llama-3.3-70b-instruct"
        local_model = os.getenv("LOCAL_LLM_MODEL", "llama3.2:3b").strip() or "llama3.2:3b"

        self.provider_configs = [
            ProviderConfig(
                name="gemini",
                tier="TIER_0",
                model=gemini_model,
                env_key="GEMINI_API_KEY",
                endpoint="https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                kind="gemini",
                fallback_env_keys=("GOOGLE_API_KEY",),
                capabilities=ProviderCapabilities(
                    supports_json_mode=True,
                    max_output_tokens=16384,
                    context_window=1000000,
                    strip_think_tags=False,
                    allows_secrets=True,
                ),
            ),
            ProviderConfig(
                name="groq",
                tier="TIER_0",
                model=groq_model,
                env_key="GROQ_API_KEY",
                endpoint="https://api.groq.com/openai/v1/chat/completions",
                kind="openai_compat",
                capabilities=ProviderCapabilities(
                    supports_json_mode=True,
                    max_output_tokens=8192,
                    context_window=128000,
                    strip_think_tags=True,
                    allows_secrets=True,
                ),
            ),
            ProviderConfig(
                name="deepseek",
                tier="TIER_0",
                model=deepseek_model,
                env_key="DEEPSEEK_API_KEY",
                endpoint="https://api.deepseek.com/v1/chat/completions",
                kind="openai_compat",
                capabilities=ProviderCapabilities(
                    supports_json_mode=True,
                    max_output_tokens=8192,
                    context_window=128000,
                    strip_think_tags=True,
                    allows_secrets=True,
                ),
            ),
            ProviderConfig(
                name="freellmapi",
                tier="TIER_0",
                model=resolve_freellmapi_model("actor"),
                env_key="FREELLMAPI_API_KEY",
                endpoint="",
                kind="freellmapi",
                capabilities=ProviderCapabilities(
                    supports_json_mode=False,
                    max_output_tokens=4096,
                    context_window=128000,
                    strip_think_tags=True,
                    allows_secrets=False,
                ),
            ),
            ProviderConfig(
                name="openrouter",
                tier="TIER_0",
                model=openrouter_model,
                env_key="OPENROUTER_API_KEY",
                endpoint="https://openrouter.ai/api/v1/chat/completions",
                kind="openai_compat",
                capabilities=ProviderCapabilities(
                    supports_json_mode=True,
                    max_output_tokens=8192,
                    context_window=128000,
                    strip_think_tags=True,
                    allows_secrets=True,
                ),
            ),
            ProviderConfig(
                name="local_slm",
                tier="TIER_1",
                model=local_model,
                env_key="LOCAL_LLM_URL",
                endpoint=os.getenv("LOCAL_LLM_URL", "").strip(),
                kind="openai_compat",
                capabilities=ProviderCapabilities(
                    supports_json_mode=False,
                    max_output_tokens=4096,
                    context_window=32768,
                    strip_think_tags=True,
                    allows_secrets=True,
                ),
            ),
        ]

        self.states: dict[str, ProviderState] = {cfg.name: ProviderState() for cfg in self.provider_configs}
        self.metrics = ProviderMetricsCollector([cfg.name for cfg in self.provider_configs])
        self.adapters: dict[str, ProviderAdapter] = {
            "gemini": GeminiAdapter(lambda *a, **kw: self._call_gemini(*a, **kw)),
            "freellmapi": FreeLLMAPIAdapter(lambda *a, **kw: self._call_freellmapi(*a, **kw)),
            "openai_compat": OpenAICompatAdapter(lambda *a, **kw: self._call_openai_compat(*a, **kw)),
        }
        self._semaphores: dict[str, asyncio.Semaphore] = {
            cfg.name: asyncio.Semaphore(self.provider_max_concurrency) for cfg in self.provider_configs
        }
        self._discovered_models_cache: dict[str, tuple[float, list[str]]] = {}
        self.active_provider: Optional[str] = None
        self.active_tier: str = "TIER_0"
        self.last_routed_via: Optional[str] = None
        self._freellmapi_probe_cache: Optional[dict[str, Any]] = None
        self._freellmapi_probe_ts: float = 0.0
        self.gateway_tokens_used: int = 0
        self.gateway_cost_usd: float = 0.0
        self._scope_budgets: dict[str, dict[str, Any]] = {}
        self._usage_reporters: dict[str, list[Any]] = {}
        self.skill_costs = SkillCostTracker()

    def _resolve_secret(self, cfg: ProviderConfig) -> str:
        if cfg.kind == "freellmapi":
            if os.getenv("FREELLMAPI_ENABLED", "false").strip().lower() != "true":
                return ""
            base_url = normalize_freellmapi_base_url(os.getenv("FREELLMAPI_BASE_URL", ""))
            api_key = os.getenv("FREELLMAPI_API_KEY", "").strip()
            return api_key if (base_url and api_key) else ""
        if cfg.name == "local_slm":
            return os.getenv("LOCAL_LLM_URL", "").strip() or cfg.endpoint
        keys_to_check = [cfg.env_key, *cfg.fallback_env_keys]
        if cfg.name == "gemini" and os.getenv("RA_ONE_ALLOW_GENERIC_API_KEY", "false").strip().lower() == "true":
            keys_to_check.append("API_KEY")
        for key_name in keys_to_check:
            val = os.getenv(key_name, "").strip()
            if val:
                return val
        return ""

    def get_provider_daily_cap(self, provider_name: str) -> int:
        env_name = f"HYDRA_DAILY_CAP_{provider_name.strip().upper()}"
        raw = os.getenv(env_name, "").strip()
        if raw:
            with contextlib.suppress(ValueError):
                return max(0, int(raw))
        return max(0, int(os.getenv("HYDRA_DAILY_CAP", str(self.provider_daily_cap))))

    def _is_configured(self, cfg: ProviderConfig) -> bool:
        return bool(self._resolve_secret(cfg))

    def _roll_daily_counter(self, st: ProviderState) -> None:
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        if st.daily_date != today:
            st.daily_date = today
            st.daily_requests = 0

    def _is_auth_reprobe_due(self, st: ProviderState, now: float) -> bool:
        if not st.disabled_reason:
            return True
        if st.disabled_at is None:
            return False
        return (now - st.disabled_at) >= self.auth_reprobe_seconds

    def _default_model_for_cfg(self, cfg: ProviderConfig, role: RoutingRole = "actor") -> str:
        if cfg.kind == "freellmapi":
            return resolve_freellmapi_model(role)
        if cfg.name == "gemini":
            return os.getenv("GEMINI_MODEL", cfg.model).strip() or cfg.model
        if cfg.name == "groq":
            return os.getenv("GROQ_MODEL", cfg.model).strip() or cfg.model
        if cfg.name == "deepseek":
            return os.getenv("DEEPSEEK_MODEL", cfg.model).strip() or cfg.model
        if cfg.name == "openrouter":
            return os.getenv("OPENROUTER_MODEL", cfg.model).strip() or cfg.model
        if cfg.name == "local_slm":
            return os.getenv("LOCAL_LLM_MODEL", cfg.model).strip() or cfg.model
        return cfg.model

    def _score_provider(
        self,
        cfg: ProviderConfig,
        role: RoutingRole,
        preferred_provider: Optional[str],
    ) -> tuple[int, int, int, int, int, float]:
        state = self.states[cfg.name]
        pref_rank = 0 if (preferred_provider and cfg.name == preferred_provider) else 1
        priority = os.getenv("FREELLMAPI_PRIORITY", "overflow").strip().lower()

        if cfg.tier == "TIER_0":
            if cfg.kind == "freellmapi":
                tier_rank = 0 if priority == "primary" else 2
            else:
                tier_rank = 1
        else:
            tier_rank = 3

        quota_rank = 1 if (state.remaining_requests is not None and state.remaining_requests <= 0) else 0
        streak_rank = state.fail_streak

        role_rank = 1
        if role == "critic" and cfg.name in ("deepseek", "gemini", "openrouter"):
            role_rank = 0
        elif role == "actor" and cfg.name in ("gemini", "groq", "deepseek"):
            role_rank = 0
        elif role == "fast" and cfg.name in ("groq", "gemini"):
            role_rank = 0

        latency_rank = state.ewma_latency_ms if state.ewma_latency_ms > 0 else 500.0
        return (pref_rank, tier_rank, quota_rank, streak_rank, role_rank, latency_rank)

    def candidates(
        self,
        role: RoutingRole = "actor",
        exclude: tuple[str, ...] = (),
        preferred_provider: Optional[str] = None,
        allow_freellmapi: bool = True,
        require_json_mode: bool = False,
        min_context_tokens: int = 0,
        require_tools: bool = False,
    ) -> list[ProviderConfig]:
        now = self._now_fn()
        live: list[ProviderConfig] = []
        excluded_set = set(exclude)

        for cfg in self.provider_configs:
            if cfg.name in excluded_set:
                continue
            if not allow_freellmapi and not cfg.capabilities.allows_secrets:
                continue
            if require_json_mode and not cfg.capabilities.supports_json_mode:
                continue
            if require_tools and not cfg.capabilities.supports_tool_calls:
                continue
            if min_context_tokens > 0 and cfg.capabilities.context_window < min_context_tokens:
                continue
            if not self._is_configured(cfg):
                continue
            state = self.states[cfg.name]
            self._roll_daily_counter(state)
            daily_cap = self.get_provider_daily_cap(cfg.name)
            if daily_cap > 0 and state.daily_requests >= daily_cap:
                continue
            if state.disabled_reason and not self._is_auth_reprobe_due(state, now):
                continue
            if now < state.cooldown_until:
                continue
            live.append(cfg)

        return sorted(live, key=lambda p: self._score_provider(p, role, preferred_provider))

    def _earliest_cooldown_wait(
        self,
        exclude: tuple[str, ...] = (),
        allow_freellmapi: bool = True,
    ) -> Optional[float]:
        now = self._now_fn()
        excluded_set = set(exclude)
        waits: list[float] = []
        for cfg in self.provider_configs:
            if cfg.name in excluded_set:
                continue
            if not allow_freellmapi and not cfg.capabilities.allows_secrets:
                continue
            if not self._is_configured(cfg):
                continue
            state = self.states[cfg.name]
            if state.disabled_reason and not self._is_auth_reprobe_due(state, now):
                continue
            if state.cooldown_until > now and state.cooldown_until != float("inf"):
                waits.append(state.cooldown_until - now)
        return min(waits) if waits else None

    @staticmethod
    def _is_json_validate_error(msg: str) -> bool:
        lower = msg.lower()
        return (
            "json_validate_failed" in lower
            or "failed_generation" in lower
            or ("http 400" in lower and "json" in lower)
        )

    @staticmethod
    def _is_quota_exceeded_body(raw_text: str) -> bool:
        lower = raw_text.lower()
        if "quota_exceeded" in lower:
            return True
        with contextlib.suppress(json.JSONDecodeError, TypeError, ValueError):
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                err = parsed.get("error")
                if isinstance(err, dict) and str(err.get("code", "")).lower() == "quota_exceeded":
                    return True
        return False

    def _record_success(
        self,
        provider_name: str,
        tier: str,
        latency_ms: float,
        remaining_reqs: Optional[int],
        tokens: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        st = self.states[provider_name]
        self._roll_daily_counter(st)
        st.daily_requests += 1
        st.fail_streak = 0
        st.cooldown_until = 0.0
        st.disabled_reason = None
        st.disabled_at = None
        st.last_error = None
        st.last_failure_category = None
        st.last_latency_ms = latency_ms
        st.ewma_latency_ms = latency_ms if st.ewma_latency_ms <= 0 else round(0.3 * latency_ms + 0.7 * st.ewma_latency_ms, 2)
        if remaining_reqs is not None:
            st.remaining_requests = remaining_reqs
        self.gateway_tokens_used += max(0, int(tokens))
        self.gateway_cost_usd = round(self.gateway_cost_usd + max(0.0, float(cost_usd)), 6)
        self.active_provider = provider_name
        self.active_tier = tier
        self.metrics.record_success(provider_name, latency_ms=latency_ms, tokens=tokens, cost_usd=cost_usd)

    def register_budget_scope(
        self,
        scope_id: str,
        max_tokens: int = 0,
        max_usd: float = 0.0,
    ) -> None:
        if not scope_id:
            return
        self._scope_budgets[scope_id] = {
            "max_tokens": max(0, int(max_tokens)),
            "max_usd": max(0.0, float(max_usd)),
            "tokens_used": 0,
            "cost_usd": 0.0,
        }

    def get_scope_usage(self, scope_id: str) -> dict[str, Any]:
        return dict(self._scope_budgets.get(scope_id, {"tokens_used": 0, "cost_usd": 0.0, "max_tokens": 0, "max_usd": 0.0}))

    def _check_gateway_budget(self, scope_id: Optional[str], max_tokens_limit: Optional[int], max_usd_limit: Optional[float]) -> None:
        if not scope_id:
            return
        rec = self._scope_budgets.setdefault(
            scope_id,
            {
                "max_tokens": max(0, int(max_tokens_limit or 0)),
                "max_usd": max(0.0, float(max_usd_limit or 0.0)),
                "tokens_used": 0,
                "cost_usd": 0.0,
            },
        )
        if max_tokens_limit and not rec["max_tokens"]:
            rec["max_tokens"] = int(max_tokens_limit)
        if max_usd_limit and not rec["max_usd"]:
            rec["max_usd"] = float(max_usd_limit)
        if rec["max_tokens"] > 0 and rec["tokens_used"] >= rec["max_tokens"]:
            raise GatewayBudgetExhaustedError(
                f"Gateway token budget exhausted for scope '{scope_id}' ({rec['tokens_used']}/{rec['max_tokens']})."
            )
        if rec["max_usd"] > 0.0 and rec["cost_usd"] >= rec["max_usd"]:
            raise GatewayBudgetExhaustedError(
                f"Gateway USD budget exhausted for scope '{scope_id}' (${rec['cost_usd']:.4f}/${rec['max_usd']:.4f})."
            )

    def set_scope_usage_reporter(self, scope_id: str, reporter: Any) -> None:
        if not scope_id or reporter is None:
            return
        self._usage_reporters.setdefault(scope_id, []).append(reporter)

    def _record_scope_usage(
        self,
        scope_id: Optional[str],
        tokens: int,
        cost_usd: float,
        *,
        provider: str = "",
        model: str = "",
    ) -> None:
        if not scope_id or scope_id not in self._scope_budgets:
            return
        rec = self._scope_budgets[scope_id]
        rec["tokens_used"] = int(rec["tokens_used"]) + max(0, int(tokens))
        rec["cost_usd"] = round(float(rec["cost_usd"]) + max(0.0, float(cost_usd)), 6)
        for cb in list(self._usage_reporters.get(scope_id, ())):
            with contextlib.suppress(Exception):
                cb(
                    scope_id,
                    {
                        "run_id": scope_id,
                        "tokens_used": int(rec["tokens_used"]),
                        "cost_usd": float(rec["cost_usd"]),
                        "provider": provider,
                        "model": model,
                    },
                )

    def classify_failure(self, exc: Exception, status_code: Optional[int] = None) -> str:
        if isinstance(exc, TruncatedOutputError):
            return "truncated_response"
        if isinstance(exc, EmptyCompletionError):
            return "empty_response"
        if isinstance(exc, RequestLevelError):
            return "request_validation"
        if isinstance(exc, ProviderAuthError) or status_code in (401, 403):
            return "authentication"
        if isinstance(exc, BillingExhaustedError) or status_code == 402:
            return "billing_exhausted"
        if status_code == 429 or RATE_LIMIT_TEXT_RE.search(str(exc)):
            return "rate_limit"
        return "transient"

    def _record_failure(
        self,
        provider_name: str,
        exc: Exception,
        retry_after: Optional[float] = None,
        status_code: Optional[int] = None,
    ) -> str:
        now = self._now_fn()
        st = self.states[provider_name]
        category = self.classify_failure(exc, status_code=status_code)
        st.last_failure_category = category
        self.metrics.record_failure(provider_name, category=category, error_msg=str(exc))

        # Request/output errors must NOT penalize provider health or trigger cooldowns
        if category in ("truncated_response", "empty_response", "request_validation"):
            st.last_error = str(exc)[:180]
            return category

        st.fail_streak += 1
        st.last_latency_ms = None
        st.last_error = str(exc)[:180]

        if category == "authentication":
            st.disabled_reason = f"Auth failure ({status_code or 401}): {str(exc)[:120]}"
            st.disabled_at = now
            st.cooldown_until = 0.0
            return "authentication"

        if category == "billing_exhausted":
            st.cooldown_until = now + 1800.0
            st.last_error = f"Billing/credits exhausted (402): {str(exc)[:140]}"
            return "billing_exhausted (1800s cooldown)"

        rng = secrets.SystemRandom()
        if category == "rate_limit":
            backoff = min(120.0, (2.0 ** min(st.fail_streak, 6)) + rng.uniform(0.25, 1.5))
            cooldown = max(retry_after or 0.0, backoff)
            st.cooldown_until = now + cooldown
            return f"rate_limit ({cooldown:.1f}s cooldown)"

        backoff = min(60.0, (1.5 * (2.0 ** min(st.fail_streak - 1, 5))) + rng.uniform(0.15, 0.85))
        st.cooldown_until = now + backoff
        return f"transient ({backoff:.1f}s cooldown)"

    async def _discover_groq_models(self, headers: dict[str, str], default_model: str, timeout_s: float) -> list[str]:
        now = self._now_fn()
        cached = self._discovered_models_cache.get("groq")
        if cached and (now - cached[0]) < self.models_cache_ttl_seconds and cached[1]:
            return list(cached[1])

        try:
            async with httpx.AsyncClient(timeout=min(8.0, timeout_s)) as client:
                m_resp = await client.get("https://api.groq.com/openai/v1/models", headers=headers)
                if m_resp.status_code == 200:
                    excluded = ("guard", "whisper", "tts", "orpheus", "playai", "canopylabs", "compound")
                    included = ("llama", "qwen", "mixtral", "gemma", "deepseek", "gpt-oss")
                    ids = [
                        str(m.get("id", ""))
                        for m in m_resp.json().get("data", [])
                        if m.get("id")
                        and not any(bad in str(m["id"]).lower() for bad in excluded)
                        and any(ok in str(m["id"]).lower() for ok in included)
                    ]
                    ordered: list[str] = []
                    if default_model in ids:
                        ordered.append(default_model)
                    for pref in ("llama-3.3", "llama3-70b", "llama-3.1", "llama-3.", "qwen", "gpt-oss", "mixtral", "gemma"):
                        for mid in ids:
                            if pref in mid.lower() and mid not in ordered:
                                ordered.append(mid)
                    for mid in ids:
                        if mid not in ordered:
                            ordered.append(mid)
                    if ordered:
                        top = ordered[:3]
                        self._discovered_models_cache["groq"] = (now, top)
                        return top
        except Exception as exc:
            logger.debug("Groq model discovery fallback to %s: %s", default_model, exc)
        return [default_model]

    async def _resolve_gemini_model(self, api_key: str, preferred_model: str, timeout_s: float) -> str:
        now = self._now_fn()
        cached = self._discovered_models_cache.get("gemini")
        if cached and (now - cached[0]) < self.models_cache_ttl_seconds and cached[1]:
            models = cached[1]
            return preferred_model if preferred_model in models else models[0]

        try:
            async with httpx.AsyncClient(timeout=min(5.0, timeout_s)) as client:
                resp = await client.get(
                    "https://generativelanguage.googleapis.com/v1beta/models",
                    headers={"x-goog-api-key": api_key},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    raw_models = data.get("models", []) if isinstance(data, dict) else []
                    supported = []
                    for item in raw_models:
                        if not isinstance(item, dict):
                            continue
                        methods = item.get("supportedGenerationMethods") or []
                        if "generateContent" not in methods:
                            continue
                        name = str(item.get("name", "")).removeprefix("models/").strip()
                        if name and "embedding" not in name.lower():
                            supported.append(name)
                    if supported:
                        self._discovered_models_cache["gemini"] = (now, supported)
                        if preferred_model in supported:
                            return preferred_model
                        for cand_pref in ("gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"):
                            if cand_pref in supported:
                                return cand_pref
                        return supported[0]
        except Exception as exc:
            logger.debug("Gemini model discovery fallback to %s: %s", preferred_model, exc)
        return preferred_model

    async def probe_freellmapi_health(self, force: bool = False) -> dict[str, Any]:
        """Lightweight cached probe (2s timeout, 30s TTL) against GET {FREELLMAPI_BASE_URL}/models."""
        if os.getenv("FREELLMAPI_ENABLED", "false").strip().lower() != "true":
            return {
                "status": "unconfigured",
                "models_available": 0,
                "last_routed_via": self.last_routed_via,
            }
        base_url = normalize_freellmapi_base_url(os.getenv("FREELLMAPI_BASE_URL", ""))
        api_key = os.getenv("FREELLMAPI_API_KEY", "").strip()
        if not base_url or not api_key:
            return {
                "status": "unconfigured",
                "models_available": 0,
                "last_routed_via": self.last_routed_via,
            }

        now = self._now_fn()
        if not force and self._freellmapi_probe_cache is not None and (now - self._freellmapi_probe_ts) < 30.0:
            cached = dict(self._freellmapi_probe_cache)
            cached["last_routed_via"] = self.last_routed_via
            return cached

        models_url = f"{base_url}/models"
        result: dict[str, Any] = {
            "status": "unreachable",
            "models_available": 0,
            "last_routed_via": self.last_routed_via,
        }
        st = self.states["freellmapi"]
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(
                    models_url,
                    headers={"Authorization": f"Bearer {api_key}"},
                )
                raw_body = resp.text
                content_type = resp.headers.get("content-type", "")
                snippet = _format_response_snippet(raw_body)
                if is_html_response(content_type, raw_body):
                    msg = f"Probe HTTP {resp.status_code} HTML response: {snippet or '(empty)'}"
                    logger.warning("[HYDRA] FREELLMAPI %s", msg)
                    st.last_error = msg[:180]
                    st.cooldown_until = now + 10.0
                elif resp.status_code == 200:
                    payload = json.loads(raw_body)
                    models_list = payload.get("data") if isinstance(payload, dict) else None
                    if not isinstance(models_list, list) and isinstance(payload, dict):
                        models_list = payload.get("models")
                    count = len(models_list) if isinstance(models_list, list) else 0
                    result = {
                        "status": "ready",
                        "models_available": count,
                        "last_routed_via": self.last_routed_via,
                    }
                    st.last_error = None
                    st.cooldown_until = 0.0
                else:
                    st.last_error = f"Probe HTTP {resp.status_code}: {snippet}"[:180]
        except Exception as exc:
            st.last_error = f"Probe error: {str(exc)[:120]}"

        self._freellmapi_probe_cache = dict(result)
        self._freellmapi_probe_ts = now
        return result

    def get_provider_statuses(self) -> list[HydraProviderStatus]:
        now = self._now_fn()
        statuses: list[HydraProviderStatus] = []
        for cfg in self.provider_configs:
            configured = self._is_configured(cfg)
            st = self.states[cfg.name]
            self._roll_daily_counter(st)
            daily_cap = self.get_provider_daily_cap(cfg.name)
            cap_ok = daily_cap <= 0 or st.daily_requests < daily_cap
            healthy = configured and cap_ok and (not st.disabled_reason) and (now >= st.cooldown_until)
            statuses.append(
                HydraProviderStatus(
                    name=cfg.name,
                    tier=cfg.tier,  # type: ignore[arg-type]
                    configured=configured,
                    healthy=healthy,
                    model=self._default_model_for_cfg(cfg, "actor"),
                    last_error=st.disabled_reason or st.last_error,
                    last_failure_category=st.last_failure_category,
                    last_latency_ms=st.last_latency_ms,
                    daily_requests=st.daily_requests,
                    daily_cap=daily_cap,
                    capabilities={
                        "supports_json_mode": cfg.capabilities.supports_json_mode,
                        "supports_tool_calls": cfg.capabilities.supports_tool_calls,
                        "supports_code_blocks": cfg.capabilities.supports_code_blocks,
                        "context_window": cfg.capabilities.context_window,
                        "max_output_tokens": cfg.capabilities.max_output_tokens,
                        "allows_secrets": cfg.capabilities.allows_secrets,
                    },
                )
            )
        return statuses

    def current_tier(self) -> str:
        now = self._now_fn()
        for cfg in self.provider_configs:
            st = self.states[cfg.name]
            if self._is_configured(cfg) and not st.disabled_reason and now >= st.cooldown_until:
                return cfg.tier
        return "TIER_3"

    def record_skill_usage(self, *, run_id: str, skill: str, tokens: int, cost_usd: float) -> None:
        self.skill_costs.record(run_id=run_id, skill=skill, tokens=tokens, cost_usd=cost_usd)

    def get_metrics_summary(self) -> dict[str, Any]:
        summary = self.metrics.summary()
        for cfg in self.provider_configs:
            st = self.states[cfg.name]
            self._roll_daily_counter(st)
            if cfg.name in summary["providers"]:
                summary["providers"][cfg.name]["daily_requests"] = st.daily_requests
                summary["providers"][cfg.name]["daily_cap"] = self.get_provider_daily_cap(cfg.name)
                summary["providers"][cfg.name]["configured"] = self._is_configured(cfg)
        summary["active_provider"] = self.active_provider
        summary["active_tier"] = self.active_tier
        summary["gateway_tokens_used"] = self.gateway_tokens_used
        summary["gateway_cost_usd"] = self.gateway_cost_usd
        summary["skill_costs"] = self.skill_costs.summary()
        return summary

    async def _call_gemini(
        self,
        api_key: str,
        cfg: ProviderConfig,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
    ) -> tuple[str, int, str, Optional[int]]:
        target_model = await self._resolve_gemini_model(api_key, self._default_model_for_cfg(cfg), timeout_s)
        endpoint = cfg.endpoint.format(model=target_model)

        system_parts = [m["content"] for m in messages if m["role"] == "system"]
        user_contents = [
            {
                "role": "model" if m["role"] == "assistant" else "user",
                "parts": [{"text": m["content"]}],
            }
            for m in messages
            if m["role"] != "system"
        ]

        thinking_budget = max(0, int(os.getenv("GEMINI_THINKING_BUDGET", "1024")))
        token_cap = min(max_tokens, cfg.capabilities.max_output_tokens)
        bumped_cap = min(cfg.capabilities.max_output_tokens, max(token_cap * 2, 8192))

        for cap_try in (token_cap, bumped_cap) if bumped_cap > token_cap else (token_cap,):
            gen_cfg: dict[str, Any] = {
                "temperature": 0.1,
                "maxOutputTokens": cap_try,
            }
            if "gemini-2.5" in target_model.lower():
                gen_cfg["thinkingConfig"] = {"thinkingBudget": thinking_budget}
            if json_mode and cfg.capabilities.supports_json_mode:
                gen_cfg["responseMimeType"] = "application/json"

            payload: dict[str, Any] = {"contents": user_contents, "generationConfig": gen_cfg}
            if system_parts:
                payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}

            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_s, connect=min(8.0, timeout_s))) as client:
                resp = await client.post(
                    endpoint,
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json=payload,
                )
                if resp.status_code == 400 and ("thinking" in resp.text.lower() or json_mode):
                    gen_cfg.pop("responseMimeType", None)
                    gen_cfg.pop("thinkingConfig", None)
                    resp = await client.post(
                        endpoint,
                        headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                        json=payload,
                    )

            rem = parse_remaining_requests(resp.headers)
            if resp.status_code in (401, 403):
                raise ProviderAuthError(f"HTTP {resp.status_code}: {resp.text[:200]}")
            if resp.status_code == 402:
                raise BillingExhaustedError(f"HTTP 402: {resp.text[:200]}")
            if resp.status_code == 429:
                retry_after = parse_retry_after_seconds(resp.headers)
                raise ProviderHTTPStatusError(
                    f"HTTP 429: {resp.text[:200]}",
                    status_code=429,
                    retry_after=retry_after,
                )
            if 400 <= resp.status_code < 500:
                raise RequestLevelError(f"HTTP {resp.status_code}: {resp.text[:200]}", status_code=resp.status_code)
            if resp.status_code >= 500:
                raise ProviderHTTPStatusError(f"HTTP {resp.status_code}: {resp.text[:200]}", status_code=resp.status_code)

            data = resp.json()
            candidates = data.get("candidates") or []
            if not isinstance(candidates, list) or not candidates:
                raise EmptyCompletionError("Empty Gemini candidate list")

            first = candidates[0] if isinstance(candidates[0], dict) else {}
            finish_reason = str(first.get("finishReason", "")).upper()
            if finish_reason == "MAX_TOKENS":
                if cap_try < bumped_cap:
                    continue
                raise TruncatedOutputError("Gemini generation truncated (finishReason=MAX_TOKENS)")
            if finish_reason in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT"):
                raise EmptyCompletionError(f"Gemini blocked completion (finishReason={finish_reason})")

            parts = first.get("content", {}).get("parts", []) if isinstance(first.get("content"), dict) else []
            text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)).strip()
            if not text:
                raise EmptyCompletionError("Gemini returned empty completion text")

            usage_meta = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
            usage = int(usage_meta.get("totalTokenCount", max(1, len(text) // 4)))
            return text, usage, target_model, rem

        raise TruncatedOutputError("Gemini generation truncated (finishReason=MAX_TOKENS)")

    async def _call_freellmapi(
        self,
        api_key: str,
        cfg: ProviderConfig,
        messages: list[dict[str, str]],
        role: RoutingRole,
        max_tokens: int,
        timeout_s: float,
        on_telemetry: Optional[TelemetryCallback] = None,
    ) -> tuple[str, int, str, Optional[str], Optional[str], Optional[int]]:
        base_url = normalize_freellmapi_base_url(os.getenv("FREELLMAPI_BASE_URL", ""))
        if not base_url:
            raise RuntimeError("FREELLMAPI_BASE_URL not configured or invalid")

        target_model = resolve_freellmapi_model(role)
        endpoint = f"{base_url}/chat/completions"
        body: dict[str, Any] = {
            "model": target_model,
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": min(max_tokens, cfg.capabilities.max_output_tokens),
        }

        for attempt in (0, 1):
            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_s, connect=min(8.0, timeout_s))) as client:
                resp = await client.post(
                    endpoint,
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json=body,
                )

            raw_body = resp.text
            content_type = resp.headers.get("content-type", "")
            rem = parse_remaining_requests(resp.headers)
            html_body = is_html_response(content_type, raw_body)
            snippet = _format_response_snippet(raw_body)
            is_transient_cold_start = resp.status_code in (502, 503, 504)

            if resp.status_code in (401, 403):
                raise ProviderAuthError(f"HTTP {resp.status_code}: {snippet}")
            if resp.status_code == 402:
                raise BillingExhaustedError(f"HTTP 402: {snippet}")

            if html_body or is_transient_cold_start:
                kind_label = "HTML" if html_body else (content_type or "transient")
                log_msg = f"[HYDRA] FREELLMAPI HTTP {resp.status_code} ({kind_label}): {snippet or '(empty body)'}"
                logger.warning("%s", log_msg)
                if on_telemetry:
                    await on_telemetry("telemetry", log_msg)

                if is_transient_cold_start and attempt == 0:
                    if on_telemetry:
                        await on_telemetry(
                            "telemetry",
                            f"[HYDRA] FREELLMAPI HTTP {resp.status_code} cold-start detected; retrying once in {int(round(self.freellmapi_cold_start_delay))}s...",
                        )
                    await asyncio.sleep(self.freellmapi_cold_start_delay)
                    continue

                raise ProviderHTTPStatusError(
                    f"HTTP {resp.status_code} {'HTML' if html_body else 'transient'} response from FreeLLMAPI: {snippet}",
                    status_code=resp.status_code,
                )

            if resp.status_code == 429 or self._is_quota_exceeded_body(raw_body):
                raise ProviderHTTPStatusError(
                    f"HTTP {resp.status_code}: {snippet}",
                    status_code=429,
                    retry_after=parse_retry_after_seconds(resp.headers),
                )

            if 400 <= resp.status_code < 500:
                raise RequestLevelError(f"HTTP {resp.status_code}: {snippet}", status_code=resp.status_code)
            if resp.status_code >= 500:
                raise ProviderHTTPStatusError(f"HTTP {resp.status_code}: {snippet}", status_code=resp.status_code)

            routed_via = resp.headers.get("x-routed-via")
            fallback_attempts = resp.headers.get("x-fallback-attempts")

            data = json.loads(raw_body)
            choices = data.get("choices") or []
            if not isinstance(choices, list) or not choices:
                raise EmptyCompletionError("Empty choices returned by FreeLLMAPI")

            choice = choices[0] if isinstance(choices[0], dict) else {}
            if str(choice.get("finish_reason", "")).lower() == "length":
                raise TruncatedOutputError("FreeLLMAPI truncated output (finish_reason=length)")

            msg_obj = choice.get("message") if isinstance(choice.get("message"), dict) else {}
            text = str(msg_obj.get("content") or "")
            if cfg.capabilities.strip_think_tags:
                text = strip_reasoning_think_tags(text)
            if not text.strip():
                raise EmptyCompletionError("Empty message content returned by FreeLLMAPI")

            usage_obj = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            usage = int(usage_obj.get("total_tokens", max(1, len(text) // 4)))
            return text, usage, target_model, routed_via, fallback_attempts, rem

        raise RuntimeError("FreeLLMAPI failed after cold-start retry")

    async def _call_openai_compat(
        self,
        api_key_or_url: str,
        cfg: ProviderConfig,
        messages: list[dict[str, str]],
        json_mode: bool,
        max_tokens: int,
        timeout_s: float,
    ) -> tuple[str, int, str, Optional[int]]:
        endpoint = api_key_or_url if cfg.name == "local_slm" else cfg.endpoint
        if cfg.name == "local_slm" and not endpoint.endswith("/chat/completions"):
            endpoint = endpoint.rstrip("/") + "/v1/chat/completions"

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if cfg.name != "local_slm":
            headers["Authorization"] = f"Bearer {api_key_or_url}"

        base_model = self._default_model_for_cfg(cfg)
        if cfg.name == "groq":
            candidate_models = await self._discover_groq_models(headers, base_model, timeout_s)
        else:
            candidate_models = [base_model]

        last_exc: Optional[Exception] = None
        capped_max_tokens = min(max_tokens, cfg.capabilities.max_output_tokens)
        bumped_max_tokens = min(cfg.capabilities.max_output_tokens, max(capped_max_tokens * 2, 8192))

        for cand_model in candidate_models:
            enforce_json = json_mode and cfg.capabilities.supports_json_mode and "qwen" not in cand_model.lower()

            async def send_req(use_json_fmt: bool, req_msgs: list[dict[str, str]], tok_limit: int) -> httpx.Response:
                body: dict[str, Any] = {
                    "model": cand_model,
                    "messages": req_msgs,
                    "temperature": 0.1,
                    "max_tokens": tok_limit,
                }
                if use_json_fmt:
                    body["response_format"] = {"type": "json_object"}
                async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_s, connect=min(8.0, timeout_s))) as client:
                    return await client.post(endpoint, headers=headers, json=body)

            for tok_try in (capped_max_tokens, bumped_max_tokens) if bumped_max_tokens > capped_max_tokens else (capped_max_tokens,):
                resp = await send_req(enforce_json, messages, tok_try)
                if resp.status_code == 400 and enforce_json:
                    detail = resp.text[:240]
                    if self._is_json_validate_error(f"HTTP 400: {detail}"):
                        repaired = list(messages) + [
                            {
                                "role": "user",
                                "content": f"Previous JSON validator rejected strict schema ({detail[:120]}). Return plain text containing only the valid JSON object.",
                            }
                        ]
                        resp = await send_req(False, repaired, tok_try)

                rem = parse_remaining_requests(resp.headers)
                if resp.status_code in (401, 403):
                    raise ProviderAuthError(f"HTTP {resp.status_code}: {resp.text[:200]}")
                if resp.status_code == 402:
                    raise BillingExhaustedError(f"HTTP 402: {resp.text[:200]}")

                if resp.status_code == 429:
                    err = ProviderHTTPStatusError(
                        f"HTTP 429: {resp.text[:200]}",
                        status_code=429,
                        retry_after=parse_retry_after_seconds(resp.headers),
                    )
                    last_exc = err
                    if cfg.name == "groq":
                        break
                    raise err

                if resp.status_code == 404 or resp.status_code >= 500 or (resp.status_code == 400 and "terms" in resp.text.lower()):
                    err = ProviderHTTPStatusError(f"HTTP {resp.status_code}: {resp.text[:200]}", status_code=resp.status_code)
                    last_exc = err
                    if cfg.name == "groq":
                        break
                    raise err

                if 400 <= resp.status_code < 500:
                    raise RequestLevelError(f"HTTP {resp.status_code}: {resp.text[:200]}", status_code=resp.status_code)

                data = resp.json()
                choices = data.get("choices") or []
                if not isinstance(choices, list) or not choices:
                    raise EmptyCompletionError(f"Empty choices returned by {cfg.name}")

                choice = choices[0] if isinstance(choices[0], dict) else {}
                if str(choice.get("finish_reason", "")).lower() == "length":
                    if tok_try < bumped_max_tokens:
                        continue
                    raise TruncatedOutputError(f"{cfg.name} truncated output (finish_reason=length)")

                msg_obj = choice.get("message") if isinstance(choice.get("message"), dict) else {}
                raw_text = str(msg_obj.get("content") or "")
                text = strip_reasoning_think_tags(raw_text) if cfg.capabilities.strip_think_tags else raw_text.strip()
                if not text.strip():
                    raise EmptyCompletionError(f"Empty content returned by {cfg.name}")

                usage_obj = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                usage = int(usage_obj.get("total_tokens", max(1, len(text) // 4)))
                return text, usage, cand_model, rem

        if last_exc:
            raise last_exc
        raise RuntimeError(f"All candidate models failed for {cfg.name}")

    async def complete(
        self,
        messages: list[dict[str, str]],
        json_mode: bool = True,
        on_telemetry: Optional[TelemetryCallback] = None,
        max_tokens: int = 4096,
        preferred_provider: Optional[str] = None,
        role: RoutingRole = "actor",
        exclude_providers: tuple[str, ...] = (),
        sensitivity: SensitivityLevel = "standard",
        deadline_seconds: Optional[float] = None,
        require_json_mode: bool = False,
        min_context_tokens: int = 0,
        require_tools: bool = False,
        budget_scope_id: Optional[str] = None,
        gateway_token_limit: Optional[int] = None,
        gateway_usd_limit: Optional[float] = None,
    ) -> HydraCompletion:
        self._check_gateway_budget(budget_scope_id, gateway_token_limit, gateway_usd_limit)
        errors: list[str] = []
        request_errors: list[RequestLevelError] = []
        provider_failures: list[str] = []
        allow_freellmapi = sensitivity != "secret"
        global_deadline = self._now_fn() + (deadline_seconds or self.global_deadline_seconds)

        attempted_names: set[str] = set()
        cooldown_waited = False

        while True:
            remaining_budget = global_deadline - self._now_fn()
            if remaining_budget <= 0.25:
                msg = "Global Hydra completion deadline exceeded."
                errors.append(msg)
                provider_failures.append(msg)
                if on_telemetry:
                    await on_telemetry("telemetry", "[HYDRA] Global completion deadline reached; halting failover cascade.")
                break

            effective_exclude = tuple(set(exclude_providers) | attempted_names)
            ordered_cfgs = self.candidates(
                role=role,
                exclude=effective_exclude,
                preferred_provider=preferred_provider,
                allow_freellmapi=allow_freellmapi,
                require_json_mode=require_json_mode,
                min_context_tokens=min_context_tokens,
                require_tools=require_tools,
            )
            if not ordered_cfgs and (require_json_mode or min_context_tokens > 0 or require_tools):
                # Fallback gracefully to capable available pool if strict capability filter empties candidates
                ordered_cfgs = self.candidates(
                    role=role,
                    exclude=effective_exclude,
                    preferred_provider=preferred_provider,
                    allow_freellmapi=allow_freellmapi,
                )
            if not ordered_cfgs and exclude_providers and not attempted_names:
                ordered_cfgs = self.candidates(
                    role=role,
                    exclude=(),
                    preferred_provider=preferred_provider,
                    allow_freellmapi=allow_freellmapi,
                )

            if not ordered_cfgs:
                if not cooldown_waited:
                    wait_needed = self._earliest_cooldown_wait(
                        exclude=exclude_providers if not attempted_names else effective_exclude,
                        allow_freellmapi=allow_freellmapi,
                    )
                    if wait_needed is not None and 0 < wait_needed <= min(self.max_cooldown_wait_seconds, remaining_budget - 1.0):
                        cooldown_waited = True
                        if on_telemetry:
                            await on_telemetry(
                                "telemetry",
                                f"[HYDRA] All providers cooling; waiting {wait_needed:.1f}s for earliest cooldown recovery.",
                            )
                        await asyncio.sleep(wait_needed)
                        attempted_names.clear()
                        continue
                break

            cfg = ordered_cfgs[0]
            attempted_names.add(cfg.name)

            secret = self._resolve_secret(cfg)
            if not secret:
                continue

            sem = self._semaphores[cfg.name]
            slot_wait = min(self.semaphore_wait_seconds, max(0.1, remaining_budget - 0.1))
            sem_acquired = False
            try:
                await asyncio.wait_for(sem.acquire(), timeout=slot_wait)
                sem_acquired = True
            except (asyncio.TimeoutError, TimeoutError):
                busy_msg = f"{cfg.name}: concurrency slot busy after {slot_wait:.1f}s; skipping without health penalty"
                errors.append(busy_msg)
                provider_failures.append(busy_msg)
                if on_telemetry:
                    await on_telemetry("telemetry", f"[HYDRA] {cfg.name.upper()} slot saturated; routing to next candidate.")
                continue

            remaining_after_wait = global_deadline - self._now_fn()
            if remaining_after_wait <= 0.25:
                if sem_acquired:
                    sem.release()
                msg = "Global Hydra completion deadline exceeded after semaphore wait."
                errors.append(msg)
                provider_failures.append(msg)
                break

            base_timeout = self.freellmapi_timeout_seconds if cfg.kind == "freellmapi" else self.timeout_seconds
            hop_timeout = min(base_timeout, max(1.0, remaining_after_wait))

            route_model = self._default_model_for_cfg(cfg, role)
            if on_telemetry:
                await on_telemetry("telemetry", f"[HYDRA] Routing inference to {cfg.name.upper()} ({cfg.tier} / {route_model})")

            started = time.perf_counter()
            routed_via: Optional[str] = None
            fallback_attempts: Optional[str] = None
            used_model = route_model
            remaining_reqs: Optional[int] = None

            try:
                adapter = self.adapters[cfg.kind]
                async with asyncio.timeout(hop_timeout):
                    ad_res = await adapter.generate(
                        secret=secret,
                        cfg=cfg,
                        messages=messages,
                        json_mode=json_mode,
                        max_tokens=max_tokens,
                        timeout_s=hop_timeout,
                        role=role,
                        on_telemetry=on_telemetry,
                    )
                content = ad_res.content
                tokens = ad_res.tokens
                used_model = ad_res.model
                remaining_reqs = ad_res.remaining_requests
                routed_via = ad_res.routed_via
                fallback_attempts = ad_res.fallback_attempts
                if routed_via:
                    self.last_routed_via = routed_via

                latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                cost_est = round((float(tokens) / 1000.0) * cfg.capabilities.cost_per_1k_tokens_usd, 6)
                self._record_success(
                    cfg.name,
                    cfg.tier,
                    latency_ms,
                    remaining_reqs,
                    tokens=tokens,
                    cost_usd=cost_est,
                )
                self._record_scope_usage(
                    budget_scope_id,
                    tokens,
                    cost_est,
                    provider=cfg.name,
                    model=used_model,
                )

                if on_telemetry:
                    if cfg.kind == "freellmapi" and routed_via:
                        retry_suffix = (
                            f" (upstream retries: {fallback_attempts})"
                            if fallback_attempts is not None and str(fallback_attempts).strip() != ""
                            else ""
                        )
                        await on_telemetry(
                            "telemetry",
                            f"[HYDRA] FREELLMAPI responded in {latency_ms}ms via {routed_via}{retry_suffix}",
                        )
                    else:
                        await on_telemetry(
                            "telemetry",
                            f"[HYDRA] {cfg.name.upper()} ({used_model}) responded in {latency_ms}ms (~{tokens} tokens).",
                        )

                return HydraCompletion(
                    content=content,
                    provider=cfg.name,
                    model=used_model,
                    tier=cfg.tier,
                    latency_ms=latency_ms,
                    tokens_estimated=tokens,
                    routed_via=routed_via,
                    fallback_attempts=fallback_attempts,
                    cost_usd_estimated=cost_est,
                )
            except asyncio.CancelledError:
                raise
            except RequestLevelError as exc:
                status_code = getattr(exc, "status_code", 400)
                classification = self._record_failure(cfg.name, exc, status_code=status_code)
                err_msg = f"{cfg.name}: RequestLevelError ({classification}) - {str(exc)[:140]}"
                errors.append(err_msg)
                request_errors.append(exc)
                if on_telemetry:
                    await on_telemetry("telemetry", f"[HYDRA REQUEST ERROR] {cfg.name.upper()} [{classification}]: {str(exc)[:100]}")
            except (asyncio.TimeoutError, TimeoutError) as exc:
                classification = self._record_failure(cfg.name, exc, status_code=504)
                err_msg = f"{cfg.name}: HopTimeout ({classification}) after {hop_timeout:.1f}s"
                errors.append(err_msg)
                provider_failures.append(err_msg)
                if on_telemetry:
                    await on_telemetry("telemetry", f"[HYDRA FAILOVER] {cfg.name.upper()} [{classification}]: hop timeout ({hop_timeout:.1f}s)")
            except Exception as exc:
                status_code = getattr(exc, "status_code", None)
                retry_after = getattr(exc, "retry_after", None)
                classification = self._record_failure(cfg.name, exc, retry_after=retry_after, status_code=status_code)
                err_msg = f"{cfg.name}: {type(exc).__name__} ({classification}) - {str(exc)[:140]}"
                errors.append(err_msg)
                provider_failures.append(err_msg)
                if on_telemetry:
                    prefix = "[HYDRA ALERT]" if classification in ("authentication", "auth_disabled") else "[HYDRA FAILOVER]"
                    await on_telemetry(
                        "telemetry",
                        f"{prefix} {cfg.name.upper()} [{classification}]: {str(exc)[:100]}",
                    )
            finally:
                if sem_acquired:
                    sem.release()

        if request_errors and not provider_failures:
            raise RequestLevelError("; ".join(str(e) for e in request_errors))

        # Tier 2: Low-Bandwidth Relay hook
        relay_reply = await self.relay.transmit_compact(messages[-1]["content"][:240] if messages else "")
        if relay_reply:
            self.active_tier = "TIER_2"
            return HydraCompletion(
                content=json.dumps({"thought": "Tier 2 relay response", "plan": [], "action": "respond", "response": relay_reply}),
                provider="low_bw_relay",
                model="relay-text",
                tier="TIER_2",
                latency_ms=0.0,
                tokens_estimated=len(relay_reply) // 4,
            )

        # Tier 3: Async Persistence Queue
        self.active_tier = "TIER_3"
        reason = "; ".join(errors) if errors else "No healthy/configured Tier 0/1 providers available"
        raise RuntimeError(f"HYDRA_EXHAUSTED: {reason}")
