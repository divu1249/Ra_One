import contextlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, MutableMapping, Optional
from urllib.parse import urlparse

from redaction import SECRET_ENV_NAMES, register_secret_value

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class EnvVarSpec:
    name: str
    category: str
    tier: str  # "required" | "conditional" | "optional" | "config"
    secret: bool
    default: str = ""
    validator: str = "non_empty"  # "non_empty" | "url" | "bool" | "int" | "float" | "csv" | "choice"
    choices: tuple[str, ...] = ()
    prefix_hint: str = ""
    effect_when_missing: str = ""


ENV_SPECS: tuple[EnvVarSpec, ...] = (
    # Security / Auth / Isolation
    EnvVarSpec("RA_ONE_API_TOKEN", "security", "required", True, "", "non_empty", (), "", "HTTP API endpoints fail closed (401)"),
    EnvVarSpec("RA_ONE_SANDBOX_BACKEND", "sandbox", "config", False, "remote", "choice", ("remote", "subprocess"), "", "Defaults to remote"),
    EnvVarSpec("RA_ONE_SANDBOX_URL", "sandbox", "conditional", False, "", "url", (), "", "Remote sandbox backend unavailable"),
    EnvVarSpec("RA_ONE_SANDBOX_SECRET", "sandbox", "conditional", True, "", "non_empty", (), "", "Remote sandbox refuses startup / fail closed"),
    EnvVarSpec("RA_ONE_SUPERVISOR_REQUIRED", "supervisor", "config", False, "true", "bool", (), "", "Defaults to true (strict signed commands)"),
    EnvVarSpec("RA_ONE_SUPERVISOR_SECRET", "supervisor", "conditional", True, "", "non_empty", (), "", "Supervisor signed kill/reset & daemon fail closed"),
    EnvVarSpec("RA_ONE_PROMOTION_SECRET", "supervisor", "conditional", True, "", "non_empty", (), "", "Tier-B promotions fail closed (operator/supervisor only)"),
    EnvVarSpec("RA_ONE_WATCHDOG_SECRET", "hardware", "conditional", True, "", "non_empty", (), "", "Hardware watchdog & ESP32 replay guard disabled"),
    EnvVarSpec("RA_ONE_APPROVAL_SECRET", "evolution", "conditional", True, "", "non_empty", (), "", "Durable mutation approvals & Tier-B promotion blocked"),
    EnvVarSpec("RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET", "evolution", "config", False, "false", "bool", (), "", "Uses ephemeral secret per boot when false"),
    EnvVarSpec("RA_ONE_BIND_HOST", "network", "config", False, "127.0.0.1", "non_empty", (), "", "Defaults to 127.0.0.1"),
    EnvVarSpec("RA_ONE_CORE_PORT", "network", "config", False, "8000", "int", (), "", "Defaults to 8000"),
    EnvVarSpec("RA_ONE_CORE_URL", "network", "config", False, "http://127.0.0.1:8000", "url", (), "", "Node proxy defaults to local Python core"),
    EnvVarSpec("RA_ONE_ALLOWED_ORIGINS", "network", "config", False, "http://localhost:3000,http://127.0.0.1:3000", "csv", (), "", "Wildcard '*' rejected"),
    EnvVarSpec("RA_ONE_TRUST_PROXY", "network", "config", False, "false", "bool", (), "", "Ignores X-Forwarded-For"),
    # Providers
    EnvVarSpec("GEMINI_API_KEY", "providers", "optional", True, "", "non_empty", (), "AIza", "Gemini provider skipped"),
    EnvVarSpec("GOOGLE_API_KEY", "providers", "optional", True, "", "non_empty", (), "AIza", "Alternate Gemini credential"),
    EnvVarSpec("GROQ_API_KEY", "providers", "optional", True, "", "non_empty", (), "gsk_", "Groq provider skipped"),
    EnvVarSpec("DEEPSEEK_API_KEY", "providers", "optional", True, "", "non_empty", (), "sk-", "DeepSeek provider skipped"),
    EnvVarSpec("OPENROUTER_API_KEY", "providers", "optional", True, "", "non_empty", (), "sk-or-", "OpenRouter provider skipped"),
    EnvVarSpec("LOCAL_LLM_URL", "providers", "optional", False, "", "url", (), "", "Local Ollama/vLLM SLM fallback skipped"),
    EnvVarSpec("LOCAL_LLM_MODEL", "providers", "config", False, "llama3.2:3b", "non_empty", (), "", "Default local model"),
    EnvVarSpec("RA_ONE_LOCAL_LLM_RUNTIME", "providers", "config", False, "", "choice", ("", "ollama", "vllm", "llamacpp", "lmstudio"), "", "Auto-detected in doctor"),
    EnvVarSpec("FREELLMAPI_ENABLED", "providers", "config", False, "false", "bool", (), "", "Overflow disabled"),
    EnvVarSpec("FREELLMAPI_BASE_URL", "providers", "conditional", False, "", "url", (), "", "FreeLLMAPI overflow skipped"),
    EnvVarSpec("FREELLMAPI_API_KEY", "providers", "conditional", True, "", "non_empty", (), "", "FreeLLMAPI overflow skipped"),
    # Profile / Policy / Budgets / Egress
    EnvVarSpec("RA_ONE_PROFILE", "runtime", "config", False, "standard", "choice", ("lite", "standard", "performance", "offline", "headless"), "", "Defaults to standard"),
    EnvVarSpec("RA_ONE_NET_MODE", "egress", "config", False, "strict", "choice", ("strict", "open-research"), "", "Defaults to strict (fail-closed if domains empty)"),
    EnvVarSpec("RA_ONE_ALLOWED_NET_DOMAINS", "egress", "optional", False, "", "csv", (), "", "Outbound net tools denied in strict mode when empty"),
    EnvVarSpec("RA_ONE_TOKEN_BUDGET", "budget", "config", False, "40000", "int", (), "", "Loop & gateway token ceiling"),
    EnvVarSpec("RA_ONE_BUDGET_USD", "budget", "config", False, "0", "float", (), "", "Loop & gateway USD cap"),
    EnvVarSpec("RA_ONE_LOOP_DEADLINE_SECONDS", "budget", "config", False, "180", "float", (), "", "Task wall deadline"),
    EnvVarSpec("HYDRA_DEADLINE_SECONDS", "budget", "config", False, "45", "float", (), "", "Hydra failover deadline"),
    EnvVarSpec("SANDBOX_TIMEOUT_SECONDS", "sandbox", "config", False, "10", "float", (), "", "Sandbox execution timeout"),
    EnvVarSpec("RA_ONE_CONFIRMATION_TTL_SECONDS", "policy", "config", False, "300", "int", (), "", "Per-call confirmation TTL"),
    EnvVarSpec("RA_ONE_HEARTBEAT_INTERVAL_SECONDS", "supervisor", "config", False, "5", "float", (), "", "Background heartbeat cadence"),
    EnvVarSpec("RA_ONE_SUPERVISOR_SOCKET", "supervisor", "optional", False, "", "non_empty", (), "", "Unix socket IPC path for out-of-process supervisor"),
    EnvVarSpec("RA_ONE_SUPERVISOR_PROMOTION_CONFIG", "supervisor", "optional", False, "", "non_empty", (), "", "Supervisor-owned promotion policy JSON path"),
    EnvVarSpec("RA_ONE_SUPERVISOR_GRACE_SECONDS", "supervisor", "config", False, "15", "float", (), "", "Grace period before fail-closed T2/T3 block on unreachable supervisor"),
    EnvVarSpec("RA_ONE_AGENT_UID", "supervisor", "optional", False, "", "int", (), "", "Agent process UID monitored by external supervisor /proc scan"),
    EnvVarSpec("RA_ONE_CANDIDATES_DIR", "evolution", "optional", False, "", "non_empty", (), "", "Shared staging directory for Tier-B candidates"),
    EnvVarSpec("RA_ONE_RELEASES_DIR", "evolution", "optional", False, "", "non_empty", (), "", "Supervisor-owned immutable releases directory"),
    EnvVarSpec("RA_ONE_IPC_GID", "supervisor", "optional", False, "", "int", (), "", "Shared Unix group ID for supervisor IPC socket permissions"),
    # Web / Memory / Hardware
    EnvVarSpec("TAVILY_API_KEY", "web", "optional", True, "", "non_empty", (), "tvly-", "Tavily web search degraded to DuckDuckGo/allowed fetch"),
    EnvVarSpec("ALLOW_JINA_SCRAPER", "web", "config", False, "false", "bool", (), "", "Jina reader disabled"),
    EnvVarSpec("RESPECT_ROBOTS_TXT", "web", "config", False, "true", "bool", (), "", "Respects robots.txt"),
    EnvVarSpec("SUPABASE_URL", "memory", "optional", False, "", "url", (), "", "Cloud pgvector disabled; local SQLite active"),
    EnvVarSpec("SUPABASE_KEY", "memory", "optional", True, "", "non_empty", (), "", "Cloud pgvector disabled; local SQLite active"),
    EnvVarSpec("ALLOW_LIVE_MUTATIONS", "evolution", "config", False, "false", "bool", (), "", "Live Tier-A/B mutation application disabled"),
    EnvVarSpec("RA_ONE_ALLOW_HARDWARE", "hardware", "config", False, "false", "bool", (), "", "Hardware GPIO/Serial actuators denied"),
    EnvVarSpec("RA_ONE_ALLOWED_PINS", "hardware", "optional", False, "", "csv", (), "", "No GPIO pins allowlisted"),
    EnvVarSpec("RA_ONE_ALLOWED_SERIAL_PORTS", "hardware", "optional", False, "", "csv", (), "", "No serial ports allowlisted"),
    EnvVarSpec("RA_ONE_WATCHDOG_TIMEOUT_SECONDS", "hardware", "config", False, "10", "float", (), "", "Watchdog cutoff period"),
    EnvVarSpec("RA_ONE_AUDIT_LOG_PATH", "audit", "config", False, "data/supervisor/audit_chain.jsonl", "non_empty", (), "", "Hash-chained audit log"),
    EnvVarSpec("RA_ONE_AUDIT_REQUIRE_ANCHOR", "audit", "config", False, "false", "bool", (), "", "Requires supervisor monotonic anchor during audit verification"),
    EnvVarSpec("RA_ONE_WORKSPACES_CONFIG", "workspaces", "config", False, "data/workspaces.json", "non_empty", (), "", "Authorized workspaces registry"),
    EnvVarSpec("RA_ONE_SECURITY_SCOPE_FILE", "security_pack", "config", False, "security_scope.toml", "non_empty", (), "", "Defensive security scope manifest"),
)

_PROVIDER_KEY_NAMES = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "LOCAL_LLM_URL",
)


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a .env file cleanly without shell execution or external dependencies."""
    parsed: dict[str, str] = {}
    if not path.is_file():
        return parsed
    text = path.read_text(encoding="utf-8", errors="replace")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        val = val.strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        else:
            # Strip inline unquoted comments preceded by whitespace
            val = re.sub(r"\s+#.*$", "", val).strip()
        parsed[key] = val
    return parsed


def load_environment(
    env_file: Optional[str] = None,
    repo_root: Optional[Path] = None,
    environ: Optional[MutableMapping[str, str]] = None,
) -> dict[str, Any]:
    """Load env vars using strict precedence: real os.environ > RA_ONE_ENV_FILE > repo .env."""
    target = environ if environ is not None else os.environ
    root = Path(repo_root) if repo_root else REPO_ROOT

    explicit_file = (env_file or target.get("RA_ONE_ENV_FILE") or "").strip()
    repo_env = root / ".env"

    loaded_from: list[str] = []
    merged_from_files: dict[str, str] = {}

    # Load repo .env first into temp dict, then override with explicit RA_ONE_ENV_FILE
    if repo_env.is_file():
        for k, v in parse_env_file(repo_env).items():
            merged_from_files[k] = v
        loaded_from.append(str(repo_env))

    if explicit_file:
        exp_path = Path(explicit_file).expanduser()
        if exp_path.is_file():
            for k, v in parse_env_file(exp_path).items():
                merged_from_files[k] = v
            loaded_from.append(str(exp_path))

    applied_keys: list[str] = []
    # Real process env ALWAYS wins over file entries (including non-empty existing env vars)
    for k, v in merged_from_files.items():
        if k not in target or not str(target.get(k, "")).strip():
            target[k] = v
            applied_keys.append(k)

    # Register all known active secret values with redaction module
    for name in SECRET_ENV_NAMES:
        val = target.get(name, "")
        if val:
            register_secret_value(val)

    return {
        "loaded_from": loaded_from,
        "explicit_env_file": explicit_file,
        "explicit_env_file_exists": bool(explicit_file and Path(explicit_file).expanduser().is_file()),
        "applied_count": len(applied_keys),
    }


def _validate_value_format(spec: EnvVarSpec, value: str) -> tuple[bool, str]:
    val = value.strip()
    if not val:
        return True, "empty"
    if spec.validator == "bool":
        if val.lower() not in ("true", "false", "1", "0", "yes", "no"):
            return False, "expected boolean (true/false)"
        return True, "ok"
    if spec.validator == "int":
        try:
            int(val)
            return True, "ok"
        except ValueError:
            return False, "expected integer"
    if spec.validator == "float":
        try:
            float(val)
            return True, "ok"
        except ValueError:
            return False, "expected number"
    if spec.validator == "url":
        parsed = urlparse(val)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False, "expected http(s):// URL"
        return True, "ok"
    if spec.validator == "choice":
        if val.lower() not in spec.choices:
            return False, f"expected one of {', '.join(c for c in spec.choices if c)}"
        return True, "ok"
    if spec.prefix_hint and len(val) >= len(spec.prefix_hint):
        # Soft format check: warn only for obvious placeholder values
        low = val.lower()
        if low in ("changeme", "your_key_here", "xxx", "replace_me", "placeholder"):
            return False, "placeholder value detected"
    return True, "ok"


def init_env_file(
    target_path: Optional[str] = None,
    repo_root: Optional[Path] = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create a mode-0600 .env template with empty placeholder values (never real secrets)."""
    root = Path(repo_root) if repo_root else REPO_ROOT
    dest = Path(target_path).expanduser() if target_path else (root / ".env")
    example_path = root / ".env.example"

    if dest.exists() and not overwrite:
        with contextlib.suppress(OSError):
            os.chmod(dest, 0o600)
        return {"ok": True, "created": False, "path": str(dest), "mode": "0600", "reason": "already_exists"}

    dest.parent.mkdir(parents=True, exist_ok=True)
    if example_path.is_file():
        content = example_path.read_text(encoding="utf-8")
    else:
        lines = ["# Ra.One 2.0 Environment Template (mode 0600)\n"]
        for spec in ENV_SPECS:
            lines.append(f"{spec.name}={spec.default}\n")
        content = "".join(lines)

    fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(dest, 0o600)
    return {"ok": True, "created": True, "path": str(dest), "mode": "0600"}


def check_env_status(
    env: Optional[Mapping[str, str]] = None,
    env_file: Optional[str] = None,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Inspect env completeness and format validity WITHOUT printing secret values or lengths."""
    working: dict[str, str] = dict(env if env is not None else os.environ)
    if env is None:
        load_info = load_environment(env_file=env_file, repo_root=repo_root, environ=working)
    else:
        load_info = {"loaded_from": [], "explicit_env_file": env_file or "", "explicit_env_file_exists": False, "applied_count": 0}

    sb_backend = (working.get("RA_ONE_SANDBOX_BACKEND") or "remote").strip().lower()
    sup_required = (working.get("RA_ONE_SUPERVISOR_REQUIRED") or "true").strip().lower() == "true"
    hw_enabled = (working.get("RA_ONE_ALLOW_HARDWARE") or "false").strip().lower() == "true"
    live_mut = (working.get("ALLOW_LIVE_MUTATIONS") or "false").strip().lower() == "true"
    req_app = (working.get("RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET") or "false").strip().lower() == "true"
    free_enabled = (working.get("FREELLMAPI_ENABLED") or "false").strip().lower() == "true"
    profile = (working.get("RA_ONE_PROFILE") or "standard").strip().lower()
    net_mode = (working.get("RA_ONE_NET_MODE") or "strict").strip().lower()

    required_missing: list[str] = []
    optional_missing: list[str] = []
    invalid_format: list[dict[str, str]] = []
    variables_report: list[dict[str, Any]] = []

    for spec in ENV_SPECS:
        raw_val = (working.get(spec.name) or "").strip()
        is_set = bool(raw_val)
        fmt_ok, fmt_reason = _validate_value_format(spec, raw_val)

        # Resolve effective requirement tier dynamically
        eff_required = spec.tier == "required"
        if spec.tier == "conditional":
            if spec.name in ("RA_ONE_SANDBOX_URL", "RA_ONE_SANDBOX_SECRET") and sb_backend == "remote":
                eff_required = True
            elif spec.name == "RA_ONE_SUPERVISOR_SECRET" and sup_required:
                eff_required = True
            elif spec.name == "RA_ONE_WATCHDOG_SECRET" and hw_enabled:
                eff_required = True
            elif spec.name in ("RA_ONE_APPROVAL_SECRET", "RA_ONE_PROMOTION_SECRET") and (live_mut or req_app):
                eff_required = True
            elif spec.name in ("FREELLMAPI_BASE_URL", "FREELLMAPI_API_KEY") and free_enabled:
                eff_required = True

        if not is_set:
            if eff_required:
                required_missing.append(spec.name)
            elif spec.tier in ("optional", "conditional"):
                optional_missing.append(spec.name)
        elif not fmt_ok:
            invalid_format.append({"name": spec.name, "reason": fmt_reason})

        variables_report.append(
            {
                "name": spec.name,
                "category": spec.category,
                "required_now": eff_required,
                "present": is_set,
                "format_valid": fmt_ok,
                "format_note": fmt_reason if not fmt_ok else ("set" if is_set else "unset"),
                "effect_when_missing": spec.effect_when_missing,
            }
        )

    configured_providers = [name for name in _PROVIDER_KEY_NAMES if bool((working.get(name) or "").strip())]
    if not configured_providers and profile != "offline":
        optional_missing.append("ANY_LLM_PROVIDER")

    enabled_features = {
        "http_auth": bool((working.get("RA_ONE_API_TOKEN") or "").strip()),
        "remote_sandbox": sb_backend == "remote" and bool((working.get("RA_ONE_SANDBOX_URL") or "").strip()) and bool((working.get("RA_ONE_SANDBOX_SECRET") or "").strip()),
        "signed_supervisor": bool((working.get("RA_ONE_SUPERVISOR_SECRET") or "").strip()) or not sup_required,
        "live_llm_providers": configured_providers,
        "cloud_memory": bool((working.get("SUPABASE_URL") or "").strip() and (working.get("SUPABASE_KEY") or "").strip()),
        "tavily_search": bool((working.get("TAVILY_API_KEY") or "").strip()),
        "hardware_actuators": hw_enabled,
        "live_mutations": live_mut,
        "net_mode": net_mode,
        "profile": profile,
    }

    if required_missing or invalid_format:
        exit_code = 3
        status = "required_missing_or_invalid"
    elif optional_missing or (not configured_providers and profile != "offline"):
        exit_code = 2
        status = "optional_missing"
    else:
        exit_code = 0
        status = "ready"

    return {
        "status": status,
        "exit_code": exit_code,
        "load_info": load_info,
        "required_missing": sorted(set(required_missing)),
        "optional_missing": sorted(set(optional_missing)),
        "invalid_format": invalid_format,
        "enabled_features": enabled_features,
        "variables": variables_report,
    }
