import json
from typing import Any
from urllib.parse import urlparse

from web_engine import build_pinned_request_target, validate_public_url_async

from .base import HardwareAdapter

try:
    import httpx  # type: ignore
except ImportError:
    httpx = None  # type: ignore


def _domain_matches(url: str, allowed_domains: tuple[str, ...]) -> bool:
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


class SafeHTTPAdapter(HardwareAdapter):
    """SSRF-guarded, domain-allowlisted HTTP GET adapter with bounded payload size."""

    name = "http"

    def __init__(self, max_response_bytes: int = 8192, timeout_seconds: float = 10.0) -> None:
        self.max_response_bytes = max(256, int(max_response_bytes))
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.disabled = False

    async def get(self, url: str, allowed_domains: tuple[str, ...] = ()) -> tuple[bool, str, str]:
        if self.disabled:
            return False, "", "SafeHTTPAdapter is in fail-safe emergency stop state."

        clean_url = (url or "").strip()
        if not clean_url:
            return False, "", "Empty URL rejected."

        if allowed_domains and not _domain_matches(clean_url, allowed_domains):
            return (
                False,
                "",
                f"Egress allowlist denied '{clean_url}' (allowed: {list(allowed_domains)}).",
            )

        allowed, reason, pinned_ips = await validate_public_url_async(clean_url, resolve_dns=True)
        if not allowed or not pinned_ips:
            return False, "", reason or "SSRF guard blocked URL"

        if httpx is None:
            return False, "", "httpx package unavailable"

        pinned_url, pin_headers, extensions = build_pinned_request_target(clean_url, pinned_ips[0])
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False) as client:
            req = client.build_request("GET", pinned_url, headers=pin_headers, extensions=extensions)
            resp = await client.send(req)

        body = resp.text[: self.max_response_bytes]
        if resp.status_code >= 400:
            return False, body, f"HTTP {resp.status_code}"
        return True, json.dumps({"status": resp.status_code, "body": body}), ""

    def emergency_stop(self) -> dict[str, Any]:
        self.disabled = True
        return {"cutoff": True, "adapter": self.name, "disabled": True}
