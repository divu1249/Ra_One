import hashlib
import json
import os
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Optional

from adapters import (
    AdapterRegistry,
    GPIOAdapter,
    SafeHTTPAdapter,
    SerialUARTAdapter,
    WorkdirFilesystemAdapter,
)
from egress import check_egress_policy, parse_allowed_domains
from hardware_watchdog import ActuatorController
from mutation_engine import IMMUTABLE_BASENAMES, IMMUTABLE_KERNEL_FILES, _is_in_immutable_package
from schemas import ErrorClass
from workspace_manager import is_protected_hud_path


def canonical_args_hash(args: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of tool arguments for per-call confirmation binding (D7)."""
    cleaned = args or {}
    payload = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class ConfirmationGrant:
    action: str
    args_hash: str
    expires_at: float
    used: bool = False


@dataclass(frozen=True)
class ToolManifest:
    name: str
    description: str
    capabilities: tuple[str, ...]
    tier: Literal["A", "B", "C"] = "A"
    requires_confirmation: bool = False
    kind: Literal["code_sandbox", "declared", "control"] = "declared"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "capabilities": list(self.capabilities),
            "tier": self.tier,
            "requires_confirmation": self.requires_confirmation,
            "kind": self.kind,
        }


@dataclass
class PolicyContext:
    workdir: str = "."
    allowed_domains: tuple[str, ...] = ()
    allowed_pins: tuple[int, ...] = ()
    allowed_serial_ports: tuple[str, ...] = ()
    confirmations: dict[tuple[str, str], ConfirmationGrant] = field(default_factory=dict)
    allow_live_mutations: bool = False
    allow_hardware: bool = False
    allow_workdir_write: bool = True
    net_mode: Optional[str] = None
    supervisor_required: bool = False
    supervisor_reachable: bool = True
    supervisor_check_fn: Optional[Callable[[], tuple[bool, str]]] = None

    def confirm_call(
        self,
        action: str,
        args: dict[str, Any],
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> str:
        """Bind a single-use, expiring confirmation to (action, canonical_args_hash)."""
        ttl = (
            float(ttl_seconds)
            if ttl_seconds is not None
            else max(1.0, float(os.getenv("RA_ONE_CONFIRMATION_TTL_SECONDS", "300")))
        )
        cur = time.time() if now is None else float(now)
        digest = canonical_args_hash(args)
        self.confirmations[(action, digest)] = ConfirmationGrant(
            action=action,
            args_hash=digest,
            expires_at=cur + ttl,
            used=False,
        )
        return digest

    def consume_confirmation(
        self,
        action: str,
        args: dict[str, Any],
        now: Optional[float] = None,
    ) -> tuple[bool, str]:
        """Verify and consume single-use confirmation bound to exact canonical args hash."""
        cur = time.time() if now is None else float(now)
        digest = canonical_args_hash(args)
        grant = self.confirmations.get((action, digest))
        if grant is None:
            return (
                False,
                f"CONFIRMATION REQUIRED: Action '{action}' requires single-use confirmation bound to exact arguments (hash {digest[:12]}).",
            )
        if grant.used:
            return (
                False,
                f"CONFIRMATION REPLAY DENIED: Single-use confirmation for '{action}' ({digest[:12]}) was already consumed.",
            )
        if cur > grant.expires_at:
            return (
                False,
                f"CONFIRMATION EXPIRED: Confirmation for '{action}' ({digest[:12]}) has expired.",
            )
        grant.used = True
        return True, ""

    @classmethod
    def from_env(
        cls,
        workdir: str = ".",
        allowed_domains: Optional[list[str]] = None,
        allowed_pins: Optional[list[int]] = None,
        allowed_serial_ports: Optional[list[str]] = None,
        confirmed_calls: Optional[list[tuple[str, dict[str, Any]]]] = None,
        net_mode: Optional[str] = None,
    ) -> "PolicyContext":
        env_domains = parse_allowed_domains()
        env_pins = []
        for raw_pin in os.getenv("RA_ONE_ALLOWED_PINS", "").split(","):
            raw_pin = raw_pin.strip()
            if raw_pin.isdigit():
                env_pins.append(int(raw_pin))
        env_serial = [
            p.strip()
            for p in os.getenv("RA_ONE_ALLOWED_SERIAL_PORTS", "").split(",")
            if p.strip()
        ]
        ctx = cls(
            workdir=workdir,
            allowed_domains=parse_allowed_domains(allowed_domains) if allowed_domains is not None else env_domains,
            allowed_pins=tuple(allowed_pins if allowed_pins is not None else env_pins),
            allowed_serial_ports=tuple(allowed_serial_ports if allowed_serial_ports is not None else env_serial),
            allow_live_mutations=os.getenv("ALLOW_LIVE_MUTATIONS", "false").strip().lower() == "true",
            allow_hardware=os.getenv("RA_ONE_ALLOW_HARDWARE", "false").strip().lower() == "true",
            net_mode=net_mode,
        )
        for act, call_args in confirmed_calls or ():
            ctx.confirm_call(act, call_args)
        return ctx


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    capability: str = ""
    needs_human: bool = False
    error_class: ErrorClass = "safety"


DEFAULT_TOOL_MANIFESTS: dict[str, ToolManifest] = {
    "respond": ToolManifest(
        name="respond",
        description="Return a direct conceptual/explanatory response.",
        capabilities=("respond:text",),
        kind="control",
    ),
    "replan": ToolManifest(
        name="replan",
        description="Decompose or revise current execution plan.",
        capabilities=("plan:revise",),
        kind="control",
    ),
    "blocked": ToolManifest(
        name="blocked",
        description="Halt execution and request human intervention.",
        capabilities=("control:blocked",),
        kind="control",
    ),
    "run_python": ToolManifest(
        name="run_python",
        description="Execute untrusted Python code inside isolated sandbox.",
        capabilities=("exec:sandbox",),
        kind="code_sandbox",
    ),
    "web_search": ToolManifest(
        name="web_search",
        description="Search public web endpoints via DuckDuckGo/Tavily.",
        capabilities=("net:read",),
    ),
    "scrape_url": ToolManifest(
        name="scrape_url",
        description="Fetch and extract clean text from a public URL through SSRF guard.",
        capabilities=("net:read",),
    ),
    "research_topic": ToolManifest(
        name="research_topic",
        description="Search + tiered scrape of public URLs for research.",
        capabilities=("net:read",),
    ),
    "http_get": ToolManifest(
        name="http_get",
        description="Declared HTTP GET tool through SSRF guard and egress allowlist.",
        capabilities=("net:read",),
    ),
    "audit_code": ToolManifest(
        name="audit_code",
        description="Inspect auditable non-secret source files in workspace.",
        capabilities=("fs:read_safe",),
    ),
    "fs_read": ToolManifest(
        name="fs_read",
        description="Read a safe non-secret file inside workspace workdir.",
        capabilities=("fs:read_safe",),
    ),
    "fs_write_workdir": ToolManifest(
        name="fs_write_workdir",
        description="Write a file inside allowed Tier-A workspace paths with undo journaling.",
        capabilities=("fs:workdir",),
    ),
    "mutate_code": ToolManifest(
        name="mutate_code",
        description="Stage and verify Tier-A self-mutation through atomic pipeline.",
        capabilities=("mutate:tier_a",),
    ),
    "promote_tool": ToolManifest(
        name="promote_tool",
        description="Verify and promote reusable Python tool into tools/learned/.",
        capabilities=("exec:sandbox", "mutate:tier_a"),
    ),
    "gpio_write": ToolManifest(
        name="gpio_write",
        description="Write HIGH/LOW or PWM state to an explicitly allowlisted GPIO pin.",
        capabilities=("gpio:write",),
        requires_confirmation=True,
    ),
    "serial_send": ToolManifest(
        name="serial_send",
        description="Send bounded frame to an explicitly allowlisted UART/serial device.",
        capabilities=("serial:write",),
        requires_confirmation=True,
    ),
    "promote_tier_b": ToolManifest(
        name="promote_tier_b",
        description="Stage and promote a Tier-B core mutation via external Supervisor IPC.",
        capabilities=("mutate:tier_b",),
        tier="B",
        requires_confirmation=True,
    ),
    "security_scan": ToolManifest(
        name="security_scan",
        description="Run authorized defensive workspace security hygiene audit.",
        capabilities=("security:defensive_scan",),
        tier="C",
        requires_confirmation=True,
    ),
}

SUPERVISOR_GATED_ACTIONS: frozenset[str] = frozenset(
    {
        "fs_write_workdir",
        "mutate_code",
        "promote_tool",
        "promote_tier_b",
        "http_get",
        "gpio_write",
        "serial_send",
        "security_scan",
    }
)


class ToolRegistry:
    def __init__(self) -> None:
        self._manifests: dict[str, ToolManifest] = dict(DEFAULT_TOOL_MANIFESTS)

    def register(self, manifest: ToolManifest) -> None:
        self._manifests[manifest.name] = manifest

    def get(self, name: str) -> Optional[ToolManifest]:
        return self._manifests.get(name)

    def list_manifests(self) -> list[dict[str, Any]]:
        return [m.to_dict() for m in self._manifests.values()]


def _is_safe_workdir_path(workdir: str, rel_path: str, write_mode: bool = False) -> tuple[bool, str, str]:
    raw = (rel_path or "").strip()
    if not raw or "\x00" in raw:
        return False, "", "Empty or malformed path."
    slashed = raw.replace("\\", "/")
    if slashed.startswith("/") or re.match(r"^[A-Za-z]:", slashed):
        return False, "", f"Absolute path '{raw}' denied."
    trimmed = re.sub(r"^(?:\./)+", "", slashed)
    parts = [p for p in trimmed.split("/") if p]
    if any(p == ".." for p in parts):
        return False, "", f"Path traversal denied: {raw}"

    normed = posixpath.normpath(trimmed)
    base_real = os.path.realpath(os.path.abspath(workdir))
    target_real = os.path.realpath(os.path.join(base_real, normed))
    try:
        common = os.path.commonpath([base_real, target_real])
    except ValueError:
        return False, "", f"Path escapes workdir: {raw}"
    if common != base_real or target_real == base_real:
        return False, "", f"Path escapes workdir: {raw}"

    resolved_rel = os.path.relpath(target_real, base_real).replace("\\", "/").lower()
    base_name = posixpath.basename(resolved_rel)
    rel_parts = resolved_rel.split("/")
    if (
        resolved_rel in IMMUTABLE_KERNEL_FILES
        or base_name in IMMUTABLE_BASENAMES
        or _is_in_immutable_package(resolved_rel)
        or base_name.startswith(".env")
        or ".git" in rel_parts
        or ".raone_snapshots" in rel_parts
        or ".raone_releases" in rel_parts
        or "data" in rel_parts
        or resolved_rel.endswith((".db", ".sqlite", ".sqlite3", ".key", ".pem", ".p12", ".pfx"))
    ):
        return False, "", f"Policy blocked access to protected path '{normed}'."

    if write_mode and (resolved_rel.startswith("server/") or is_protected_hud_path(resolved_rel)):
        return False, "", f"Policy blocked write to protected HUD/server path '{normed}'."

    return True, target_real, ""


class PolicyEngine:
    """Default-deny capability policy gate inspecting every action/tool before execution."""

    def __init__(self, registry: Optional[ToolRegistry] = None) -> None:
        self.registry = registry or ToolRegistry()

    def authorize(
        self,
        action: str,
        args: dict[str, Any],
        context: PolicyContext,
        now: Optional[float] = None,
    ) -> PolicyDecision:
        manifest = self.registry.get(action)
        if manifest is None:
            return PolicyDecision(
                allowed=False,
                reason=f"POLICY DENIED (default-deny): Unknown or undeclared action '{action}'.",
                capability="unknown",
                needs_human=True,
                error_class="safety",
            )

        if context.supervisor_required and action in SUPERVISOR_GATED_ACTIONS:
            if context.supervisor_check_fn is not None:
                sup_ok, sup_err = context.supervisor_check_fn()
            else:
                sup_ok = bool(context.supervisor_reachable)
                sup_err = "Supervisor IPC unreachable beyond grace period."
            if not sup_ok:
                return PolicyDecision(
                    allowed=False,
                    reason=f"SUPERVISOR FAIL-CLOSED: Action '{action}' blocked because external supervisor is unreachable ({sup_err}).",
                    capability=",".join(manifest.capabilities),
                    needs_human=True,
                    error_class="safety",
                )

        if "mutate:tier_b" in manifest.capabilities and not context.allow_live_mutations:
            return PolicyDecision(
                allowed=False,
                reason="POLICY DENIED: Tier-B promotion requires ALLOW_LIVE_MUTATIONS=true.",
                capability="mutate:tier_b",
                needs_human=True,
                error_class="safety",
            )

        if "security:defensive_scan" in manifest.capabilities:
            from security_pack import SecurityDefensivePack

            pack = SecurityDefensivePack()
            auth = pack.authorize_request(
                request_text=str(args.get("request_text") or ""),
                target_host_or_url=str(args.get("target_host") or "") or None,
                checks=args.get("checks") if isinstance(args.get("checks"), list) else None,
                target_dir=str(args.get("target_dir") or args.get("path") or "") or None,
                workspace_root=context.workdir,
                confirmed=True,
                require_t3_confirmation=False,
            )
            if not auth.get("ok"):
                return PolicyDecision(
                    allowed=False,
                    reason=str(auth.get("reason") or "Security scan rejected by scope policy."),
                    capability="security:defensive_scan",
                    needs_human=True,
                    error_class="safety",
                )

        # Validate domain/parameter constraints BEFORE consuming a single-use confirmation
        if "net:read" in manifest.capabilities:
            target_url = str(args.get("url") or "").strip()
            if action in ("scrape_url", "http_get"):
                if not target_url:
                    return PolicyDecision(
                        allowed=False,
                        reason=f"Action '{action}' requires a non-empty URL.",
                        capability="net:read",
                        needs_human=False,
                        error_class="request_level",
                    )
                egress_ok, egress_msg = check_egress_policy(
                    target_url,
                    allowed_domains=context.allowed_domains,
                    net_mode=context.net_mode,
                    is_search=False,
                )
            else:
                # web_search & research_topic also pass unified egress gate (D6)
                egress_ok, egress_msg = check_egress_policy(
                    None,
                    allowed_domains=context.allowed_domains,
                    net_mode=context.net_mode,
                    is_search=True,
                )
            if not egress_ok:
                return PolicyDecision(
                    allowed=False,
                    reason=egress_msg,
                    capability="net:read",
                    needs_human=True,
                    error_class="safety",
                )

        if "fs:read_safe" in manifest.capabilities and action == "fs_read":
            target = str(args.get("target_file") or args.get("path") or "").strip()
            ok, _abs, err = _is_safe_workdir_path(context.workdir, target, write_mode=False)
            if not ok:
                return PolicyDecision(allowed=False, reason=err, capability="fs:read_safe", needs_human=True, error_class="safety")

        if "fs:workdir" in manifest.capabilities:
            if not context.allow_workdir_write:
                return PolicyDecision(
                    allowed=False,
                    reason="POLICY DENIED: Workdir writes are disabled in current context.",
                    capability="fs:workdir",
                    needs_human=True,
                    error_class="safety",
                )
            target = str(args.get("target_file") or args.get("path") or "").strip()
            ok, _abs, err = _is_safe_workdir_path(context.workdir, target, write_mode=True)
            if not ok:
                return PolicyDecision(allowed=False, reason=err, capability="fs:workdir", needs_human=True, error_class="safety")

        if "gpio:write" in manifest.capabilities:
            if not context.allow_hardware:
                return PolicyDecision(
                    allowed=False,
                    reason="POLICY DENIED: Hardware actuators are disabled (RA_ONE_ALLOW_HARDWARE=false).",
                    capability="gpio:write",
                    needs_human=True,
                    error_class="safety",
                )
            raw_pin = args.get("pin")
            try:
                pin_num = int(raw_pin)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return PolicyDecision(
                    allowed=False,
                    reason="POLICY DENIED: gpio_write requires integer 'pin'.",
                    capability="gpio:write",
                    needs_human=True,
                    error_class="safety",
                )
            if pin_num not in context.allowed_pins:
                return PolicyDecision(
                    allowed=False,
                    reason=f"POLICY DENIED: GPIO pin {pin_num} is not explicitly allowlisted ({list(context.allowed_pins)}).",
                    capability=f"gpio:pin{pin_num}",
                    needs_human=True,
                    error_class="safety",
                )

        if "serial:write" in manifest.capabilities:
            if not context.allow_hardware:
                return PolicyDecision(
                    allowed=False,
                    reason="POLICY DENIED: Serial hardware writes are disabled (RA_ONE_ALLOW_HARDWARE=false).",
                    capability="serial:write",
                    needs_human=True,
                    error_class="safety",
                )
            port = str(args.get("port") or "").strip()
            if not port or port not in context.allowed_serial_ports:
                return PolicyDecision(
                    allowed=False,
                    reason=f"POLICY DENIED: Serial port '{port}' is not explicitly allowlisted ({list(context.allowed_serial_ports)}).",
                    capability=f"serial:{port or 'unset'}",
                    needs_human=True,
                    error_class="safety",
                )

        if manifest.requires_confirmation:
            ok_conf, conf_err = context.consume_confirmation(action, args, now=now)
            if not ok_conf:
                return PolicyDecision(
                    allowed=False,
                    reason=conf_err,
                    capability=",".join(manifest.capabilities),
                    needs_human=True,
                    error_class="safety",
                )

        return PolicyDecision(allowed=True, reason="Authorized", capability=",".join(manifest.capabilities))


class DeclaredToolExecutor:
    """Executes policy-approved typed declared tools deterministically via Stage 6 adapters."""

    def __init__(
        self,
        actuator_controller: Optional[ActuatorController] = None,
        adapter_registry: Optional[AdapterRegistry] = None,
    ) -> None:
        self.actuators = actuator_controller or ActuatorController()
        self.adapters = adapter_registry or AdapterRegistry()
        if self.adapters.get("gpio") is None:
            self.adapters.register(GPIOAdapter(controller=self.actuators))
        if self.adapters.get("serial") is None:
            self.adapters.register(SerialUARTAdapter(controller=self.actuators))
        if self.adapters.get("http") is None:
            self.adapters.register(SafeHTTPAdapter())

    def emergency_stop_all(self) -> dict[str, Any]:
        return self.adapters.emergency_stop_all()

    async def execute(self, action: str, args: dict[str, Any], context: PolicyContext) -> tuple[bool, str, str]:
        if action == "fs_read":
            target = str(args.get("target_file") or args.get("path") or "").strip()
            fs_adapter = WorkdirFilesystemAdapter(workdir=context.workdir)
            return await fs_adapter.read_text_async(target)

        if action == "fs_write_workdir":
            target = str(args.get("target_file") or args.get("path") or "").strip()
            content = str(args.get("content") if args.get("content") is not None else args.get("code") or "")
            fs_adapter = WorkdirFilesystemAdapter(workdir=context.workdir)
            return await fs_adapter.write_text_async(target, content)

        if action == "http_get":
            url = str(args.get("url") or "").strip()
            http_adapter = self.adapters.get("http")
            if not isinstance(http_adapter, SafeHTTPAdapter):
                http_adapter = SafeHTTPAdapter()
            return await http_adapter.get(url, allowed_domains=context.allowed_domains)

        if action == "gpio_write":
            pin = int(args["pin"])
            value = int(bool(args.get("value", 0)))
            gpio_adapter = self.adapters.get("gpio")
            if isinstance(gpio_adapter, GPIOAdapter):
                res = gpio_adapter.write_pin(pin, value)
            else:
                res = self.actuators.write_gpio(pin, value)
            return bool(res.get("ok")), json.dumps(res), str(res.get("error", ""))

        if action == "serial_send":
            port = str(args["port"])
            payload = str(args.get("payload") or "")
            serial_adapter = self.adapters.get("serial")
            if isinstance(serial_adapter, SerialUARTAdapter):
                res = serial_adapter.send(port, payload)
            else:
                res = self.actuators.send_serial(port, payload)
            return bool(res.get("ok")), json.dumps(res), str(res.get("error", ""))

        return False, "", f"No executor registered for declared tool '{action}'."
