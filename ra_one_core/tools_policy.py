import asyncio
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from hardware_watchdog import ActuatorController
from mutation_engine import IMMUTABLE_BASENAMES, IMMUTABLE_KERNEL_FILES
from schemas import ErrorClass
from web_engine import build_pinned_request_target, validate_public_url_async

try:
    import httpx  # type: ignore
except ImportError:
    httpx = None  # type: ignore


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
    confirmed_actions: set[str] = field(default_factory=set)
    allow_live_mutations: bool = False
    allow_hardware: bool = False
    allow_workdir_write: bool = True

    @classmethod
    def from_env(
        cls,
        workdir: str = ".",
        allowed_domains: Optional[list[str]] = None,
        allowed_pins: Optional[list[int]] = None,
        allowed_serial_ports: Optional[list[str]] = None,
        confirmed_actions: Optional[set[str]] = None,
    ) -> "PolicyContext":
        env_domains = [
            d.strip().lower().lstrip(".")
            for d in os.getenv("RA_ONE_ALLOWED_NET_DOMAINS", "").split(",")
            if d.strip()
        ]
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
        return cls(
            workdir=workdir,
            allowed_domains=tuple(d.lower().lstrip(".") for d in (allowed_domains if allowed_domains is not None else env_domains)),
            allowed_pins=tuple(allowed_pins if allowed_pins is not None else env_pins),
            allowed_serial_ports=tuple(allowed_serial_ports if allowed_serial_ports is not None else env_serial),
            confirmed_actions=set(confirmed_actions or ()),
            allow_live_mutations=os.getenv("ALLOW_LIVE_MUTATIONS", "false").strip().lower() == "true",
            allow_hardware=os.getenv("RA_ONE_ALLOW_HARDWARE", "false").strip().lower() == "true",
        )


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
        description="Declared HTTP GET tool through SSRF guard and optional domain allowlist.",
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
        description="Write a file inside allowed Tier-A workspace paths.",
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
}


class ToolRegistry:
    def __init__(self) -> None:
        self._manifests: dict[str, ToolManifest] = dict(DEFAULT_TOOL_MANIFESTS)

    def register(self, manifest: ToolManifest) -> None:
        self._manifests[manifest.name] = manifest

    def get(self, name: str) -> Optional[ToolManifest]:
        return self._manifests.get(name)

    def list_manifests(self) -> list[dict[str, Any]]:
        return [m.to_dict() for m in self._manifests.values()]


def _domain_matches_allowlist(url: str, allowed_domains: tuple[str, ...]) -> bool:
    if not allowed_domains:
        return True
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        return False
    for dom in allowed_domains:
        clean_dom = dom.strip().lstrip(".").lower()
        if host == clean_dom or host.endswith("." + clean_dom):
            return True
    return False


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
    if (
        resolved_rel in IMMUTABLE_KERNEL_FILES
        or base_name in IMMUTABLE_BASENAMES
        or base_name.startswith(".env")
        or ".git" in resolved_rel.split("/")
        or ".raone_snapshots" in resolved_rel.split("/")
        or "data" in resolved_rel.split("/")
        or resolved_rel.endswith((".db", ".sqlite", ".key", ".pem"))
    ):
        return False, "", f"Policy blocked access to protected path '{normed}'."

    if write_mode and resolved_rel.startswith("server/"):
        return False, "", f"Policy blocked write to '{normed}'."

    return True, target_real, ""


class PolicyEngine:
    """Default-deny capability policy gate inspecting every action/tool before execution."""

    def __init__(self, registry: Optional[ToolRegistry] = None) -> None:
        self.registry = registry or ToolRegistry()

    def authorize(self, action: str, args: dict[str, Any], context: PolicyContext) -> PolicyDecision:
        manifest = self.registry.get(action)
        if manifest is None:
            return PolicyDecision(
                allowed=False,
                reason=f"POLICY DENIED (default-deny): Unknown or undeclared action '{action}'.",
                capability="unknown",
                needs_human=True,
                error_class="safety",
            )

        if manifest.requires_confirmation and action not in context.confirmed_actions:
            return PolicyDecision(
                allowed=False,
                reason=f"CONFIRMATION REQUIRED: Action '{action}' requires explicit human confirmation.",
                capability=",".join(manifest.capabilities),
                needs_human=True,
                error_class="safety",
            )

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
                if context.allowed_domains and not _domain_matches_allowlist(target_url, context.allowed_domains):
                    return PolicyDecision(
                        allowed=False,
                        reason=f"POLICY DENIED (egress allowlist): '{target_url}' is outside allowed domains {list(context.allowed_domains)}.",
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

        return PolicyDecision(allowed=True, reason="Authorized", capability=",".join(manifest.capabilities))


class DeclaredToolExecutor:
    """Executes policy-approved typed declared tools deterministically."""

    def __init__(self, actuator_controller: Optional[ActuatorController] = None) -> None:
        self.actuators = actuator_controller or ActuatorController()

    async def execute(self, action: str, args: dict[str, Any], context: PolicyContext) -> tuple[bool, str, str]:
        if action == "fs_read":
            target = str(args.get("target_file") or args.get("path") or "").strip()
            ok, abs_path, err = _is_safe_workdir_path(context.workdir, target, write_mode=False)
            if not ok:
                return False, "", err
            if not os.path.isfile(abs_path):
                return False, "", f"FileNotFoundError: {target}"

            def _read() -> tuple[bool, str]:
                with open(abs_path, "rb") as f:
                    raw = f.read(65536)
                if b"\x00" in raw:
                    return False, f"BinaryFileError: {target} is binary."
                return True, raw.decode("utf-8", errors="replace")

            r_ok, text = await asyncio.to_thread(_read)
            return r_ok, (text if r_ok else ""), ("" if r_ok else text)

        if action == "fs_write_workdir":
            target = str(args.get("target_file") or args.get("path") or "").strip()
            content = str(args.get("content") if args.get("content") is not None else args.get("code") or "")
            ok, abs_path, err = _is_safe_workdir_path(context.workdir, target, write_mode=True)
            if not ok:
                return False, "", err

            def _write() -> None:
                os.makedirs(os.path.dirname(abs_path), exist_ok=True)
                with open(abs_path, "w", encoding="utf-8") as f:
                    f.write(content)

            await asyncio.to_thread(_write)
            return True, f"Wrote {len(content)} bytes to {target}", ""

        if action == "http_get":
            url = str(args.get("url") or "").strip()
            allowed, reason, pinned_ips = await validate_public_url_async(url, resolve_dns=True)
            if not allowed or not pinned_ips:
                return False, "", reason or "SSRF guard blocked URL"
            if httpx is None:
                return False, "", "httpx package unavailable"
            pinned_url, pin_headers, extensions = build_pinned_request_target(url, pinned_ips[0])
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                req = client.build_request("GET", pinned_url, headers=pin_headers, extensions=extensions)
                resp = await client.send(req)
            body = resp.text[:8192]
            if resp.status_code >= 400:
                return False, body, f"HTTP {resp.status_code}"
            return True, json.dumps({"status": resp.status_code, "body": body}), ""

        if action == "gpio_write":
            pin = int(args["pin"])
            value = int(bool(args.get("value", 0)))
            res = self.actuators.write_gpio(pin, value)
            return bool(res.get("ok")), json.dumps(res), str(res.get("error", ""))

        if action == "serial_send":
            port = str(args["port"])
            payload = str(args.get("payload") or "")
            res = self.actuators.send_serial(port, payload)
            return bool(res.get("ok")), json.dumps(res), str(res.get("error", ""))

        return False, "", f"No executor registered for declared tool '{action}'."
