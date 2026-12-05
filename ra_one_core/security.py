import ctypes
import ctypes.util
import hashlib
import hmac
import os
import sys
import threading
import time
from collections import defaultdict, deque
from typing import Any, Mapping, Optional


def resolve_bind_host(env: Optional[Mapping[str, str]] = None) -> str:
    source = env if env is not None else os.environ
    raw = (source.get("RA_ONE_BIND_HOST") or source.get("HOST") or "127.0.0.1").strip()
    return raw or "127.0.0.1"


def resolve_bind_port(env: Optional[Mapping[str, str]] = None, default: int = 8000) -> int:
    source = env if env is not None else os.environ
    raw = (source.get("RA_ONE_CORE_PORT") or source.get("PORT") or "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        if 1 <= parsed <= 65535:
            return parsed
    except ValueError:
        return default
    return default


def parse_positive_int(raw: Optional[str], default: int, minimum: int = 1, maximum: int = 100000) -> int:
    if not raw or not raw.strip():
        return default
    try:
        val = int(raw.strip())
        return max(minimum, min(maximum, val))
    except ValueError:
        return default


def parse_allowed_origins(raw: Optional[str]) -> list[str]:
    """Parse explicit CORS allowlist. Never permits wildcard '*' origins."""
    if not raw:
        return []
    origins: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        origin = part.strip().rstrip("/")
        if not origin or origin == "*":
            continue
        if not (origin.startswith("http://") or origin.startswith("https://")):
            continue
        if origin not in seen:
            seen.add(origin)
            origins.append(origin)
    return origins


def verify_bearer_token(authorization_header: Optional[str], expected_token: Optional[str]) -> bool:
    """Fail-closed constant-time Bearer token verification."""
    expected = (expected_token or "").strip()
    if not expected or not authorization_header:
        return False

    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2:
        return False
    scheme, provided = parts[0], parts[1].strip()
    if scheme.lower() != "bearer" or not provided:
        return False

    provided_digest = hashlib.sha256(provided.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(provided_digest, expected_digest)


def resolve_client_ip(
    remote_addr: Optional[str],
    x_forwarded_for: Optional[str] = None,
    trust_proxy: bool = False,
) -> str:
    if trust_proxy and x_forwarded_for:
        hops = [part.strip() for part in x_forwarded_for.split(",") if part.strip()]
        if hops:
            return hops[-1]
    cleaned = (remote_addr or "").strip()
    return cleaned or "unknown"


def minimal_health_payload(status: str = "online") -> dict[str, Any]:
    return {
        "status": status,
        "core": "RA.ONE 2.0 // H.A.R.T.",
        "auth_required": True,
    }


def disable_process_dumpable() -> bool:
    """Set PR_SET_DUMPABLE=0 on Linux so non-root child processes cannot read /proc/<pid>/environ or ptrace."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        libc = ctypes.CDLL(libc_name, use_errno=True)
        pr_set_dumpable = 4
        rc = int(libc.prctl(pr_set_dumpable, 0, 0, 0, 0))
        return rc == 0
    except Exception:
        return False


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1.0, float(window_seconds))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._calls = 0

    def check(self, key: str, now: Optional[float] = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_seconds

        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                retry_after = max(1, int(self.window_seconds - (ts - oldest)) + 1)
                return False, retry_after

            bucket.append(ts)
            self._calls += 1
            if self._calls % 250 == 0:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            return True, 0


class ConcurrencyLimiter:
    """Thread-safe slot limiter for concurrent SSE /chat executions."""

    def __init__(self, max_concurrent: int = 4) -> None:
        self.max_concurrent = max(1, int(max_concurrent))
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active

    def try_acquire(self) -> bool:
        with self._lock:
            if self._active >= self.max_concurrent:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1


def generate_runner_secret(num_bytes: int = 32) -> str:
    """Generate a dedicated high-entropy secret for sandbox_runner (never derived from API token)."""
    import secrets as _secrets

    return _secrets.token_urlsafe(max(24, int(num_bytes)))


def validate_startup_config(env: Optional[Mapping[str, str]] = None) -> list[str]:
    """Check required production security settings at startup without exposing secret values."""
    src = env if env is not None else os.environ
    issues: list[str] = []

    if not (src.get("RA_ONE_API_TOKEN") or "").strip():
        issues.append("RA_ONE_API_TOKEN is empty; protected HTTP endpoints will fail closed (401).")

    sb_mode = (src.get("RA_ONE_SANDBOX_BACKEND") or "remote").strip().lower()
    if sb_mode == "remote":
        if not (src.get("RA_ONE_SANDBOX_URL") or "").strip():
            issues.append("RA_ONE_SANDBOX_URL is missing for remote sandbox backend.")
        if not (src.get("RA_ONE_SANDBOX_SECRET") or "").strip():
            issues.append("RA_ONE_SANDBOX_SECRET is missing; remote sandbox execution will fail closed.")

    live_mut = (src.get("ALLOW_LIVE_MUTATIONS") or "false").strip().lower() == "true"
    req_app = (src.get("RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET") or "false").strip().lower() == "true"
    if (live_mut or req_app) and not (src.get("RA_ONE_APPROVAL_SECRET") or "").strip():
        issues.append("RA_ONE_APPROVAL_SECRET is missing while live or durable staged mutations are enabled.")

    return issues

