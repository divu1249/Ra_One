import logging
import os
import re
from typing import Any, Mapping, Optional

SECRET_ENV_NAMES: tuple[str, ...] = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "FREELLMAPI_API_KEY",
    "TAVILY_API_KEY",
    "SUPABASE_KEY",
    "RA_ONE_API_TOKEN",
    "RA_ONE_APPROVAL_SECRET",
    "RA_ONE_PROMOTION_SECRET",
    "RA_ONE_SUPERVISOR_SECRET",
    "RA_ONE_WATCHDOG_SECRET",
    "RA_ONE_SANDBOX_SECRET",
)

_SENSITIVE_KEY_WORDS = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "private_key",
)

_REGEX_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-+/=]{4,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}"), "[REDACTED_GROQ_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\btvly-[A-Za-z0-9_-]{8,}"), "[REDACTED_TAVILY_KEY]"),
    (re.compile(r"\bsk-or-(?:v\d+-)?[A-Za-z0-9_-]{8,}"), "[REDACTED_OPENROUTER_KEY]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|x-api-key|x-sandbox-secret|access_token|refresh_token|client_secret|"
            r"supervisor_secret|approval_secret|watchdog_secret|password)\b(\s*[=:]\s*)(['\"]?)([^\s'\",;}{]{4,})\3"
        ),
        r"\1\2[REDACTED]",
    ),
)

_EXTRA_SECRETS: set[str] = set()


def register_secret_value(value: Optional[str]) -> None:
    """Register an explicit runtime secret so redact_secrets always scrubs it."""
    val = (value or "").strip()
    if len(val) >= 6:
        _EXTRA_SECRETS.add(val)


def _active_secret_values(env: Optional[Mapping[str, str]] = None) -> list[str]:
    src = env if env is not None else os.environ
    vals: set[str] = set(_EXTRA_SECRETS)
    for name in SECRET_ENV_NAMES:
        raw = (src.get(name) or "").strip()
        if len(raw) >= 6:
            vals.add(raw)
    return sorted(vals, key=len, reverse=True)


def redact_secrets(text: Any, env: Optional[Mapping[str, str]] = None) -> str:
    """Scrub secret values, bearer headers, and token-shaped strings from any log/CLI string."""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return out

    for secret in _active_secret_values(env=env):
        if secret in out:
            out = out.replace(secret, "[REDACTED]")

    for pattern, repl in _REGEX_REPLACEMENTS:
        out = pattern.sub(repl, out)
    return out


def _is_sensitive_key(key: str) -> bool:
    low = key.strip().lower()
    if low in ("tokens_used", "token_budget", "max_tokens", "ra_one_token_budget"):
        return False
    return any(w in low for w in _SENSITIVE_KEY_WORDS)


def redact_data(obj: Any, env: Optional[Mapping[str, str]] = None) -> Any:
    """Recursively redact secrets from dicts, lists, tuples, and strings."""
    if isinstance(obj, str):
        return redact_secrets(obj, env=env)
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            if _is_sensitive_key(k_str) and isinstance(v, str) and v.strip():
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_data(v, env=env)
        return cleaned
    if isinstance(obj, list):
        return [redact_data(item, env=env) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_data(item, env=env) for item in obj)
    return obj


class RedactingLogFilter(logging.Filter):
    """Logging filter that guarantees secrets never reach log handlers in plaintext."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        redacted = redact_secrets(rendered)
        if redacted != rendered:
            record.msg = redacted
            record.args = ()
        elif isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {k: redact_data(v) for k, v in record.args.items()}
                elif isinstance(record.args, tuple):
                    record.args = tuple(redact_data(a) for a in record.args)
        return True


def install_log_redaction(target_logger: Optional[logging.Logger] = None) -> None:
    """Idempotently attach RedactingLogFilter to root logger and active handlers."""
    root = target_logger or logging.getLogger()
    if not any(isinstance(f, RedactingLogFilter) for f in root.filters):
        root.addFilter(RedactingLogFilter())
    for handler in root.handlers:
        if not any(isinstance(f, RedactingLogFilter) for f in handler.filters):
            handler.addFilter(RedactingLogFilter())
