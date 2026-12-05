import asyncio
import contextlib
import hashlib
import html
import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import quote_plus, unquote, urlparse, urljoin, urlunparse
from urllib.robotparser import RobotFileParser

try:
    import httpx  # type: ignore
except ImportError:
    httpx = None  # type: ignore

try:
    from bs4 import BeautifulSoup  # type: ignore
except ImportError:
    BeautifulSoup = None  # type: ignore

try:
    from ddgs import DDGS  # type: ignore
except ImportError:
    try:
        from duckduckgo_search import DDGS  # type: ignore
    except ImportError:
        DDGS = None  # type: ignore


TelemetryFn = Callable[[str, str], Awaitable[None]]

MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2MB strict cap
DEFAULT_TIMEOUT_SECONDS = 12.0
MAX_FETCH_WALL_SECONDS = 25.0
MAX_REDIRECT_HOPS = 5
MAX_CONTEXT_CHARS = 6000

CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

DEFAULT_BOT_USER_AGENT = "RaOneResearchBot/2.0 (+https://raone.local/bot)"
ROBOTS_CACHE_TTL_SECONDS = 600.0
DEFAULT_MIN_DOMAIN_INTERVAL_SECONDS = 0.75

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "0.0.0.0",  # noqa: S104  # nosec B104 - SSRF destination denylist, not a bind address
    "::1",
    "::",
}


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str


@dataclass
class ScrapeResult:
    ok: bool
    url: str
    title: str
    text: str
    links: list[str]
    code_blocks: list[str]
    tier_used: str  # "tier1_httpx" | "tier2_jina" | "tier3_cache" | "blocked" | "error"
    wrapped_content: str
    error: str = ""


def parse_ip_literal(hostname: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard, bracketed IPv6, decimal integer, hex, octal, and short IPv4 literals."""
    clean = hostname.strip().strip("[]").split("%", 1)[0]
    if not clean:
        return None
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(clean)

    # Decimal or hex single-integer IPv4 literal (e.g. 2130706433, 0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+", clean):
        try:
            val = int(clean, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    if re.fullmatch(r"[0-9]+", clean):
        try:
            val = int(clean, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None

    # Octal / shorthand dotted IPv4 (e.g. 0177.0.0.1, 127.1)
    if all(part and re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", part) for part in clean.split(".")):
        try:
            packed = socket.inet_aton(clean)
            return ipaddress.IPv4Address(packed)
        except OSError:
            return None

    return None


def _is_forbidden_ip_obj(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_forbidden_ip_obj(addr.ipv4_mapped)
        if addr.sixtofour is not None and _is_forbidden_ip_obj(addr.sixtofour):
            return True
        if addr.teredo is not None:
            if _is_forbidden_ip_obj(addr.teredo[0]) or _is_forbidden_ip_obj(addr.teredo[1]):
                return True
        if addr in NAT64_WELL_KNOWN or addr in NAT64_LOCAL:
            return True
    else:
        if addr in CGNAT_NETWORK:
            return True

    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_forbidden_ip(ip_str: str) -> bool:
    parsed = parse_ip_literal(ip_str)
    if parsed is None:
        return True
    return _is_forbidden_ip_obj(parsed)


def _validate_url_syntax_and_literal(raw_url: str) -> tuple[bool, str, str, Optional[str]]:
    trimmed = raw_url.strip()
    if not trimmed:
        return False, "Empty URL rejected.", "", None
    parsed = urlparse(trimmed)
    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported scheme '{parsed.scheme}'. Only http and https are allowed.", "", None
    if parsed.username or parsed.password:
        return False, "Embedded URL credentials are not allowed.", "", None
    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        return False, "Missing hostname in URL.", "", None
    if (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        return False, f"SSRF Guard blocked restricted hostname: {hostname}", "", None

    ip_obj = parse_ip_literal(hostname)
    if ip_obj is not None:
        if _is_forbidden_ip_obj(ip_obj):
            return False, f"SSRF Guard blocked non-public IP: {hostname}", "", None
        return True, "", hostname, str(ip_obj)

    return True, "", hostname, None


async def validate_public_url_async(
    raw_url: str,
    resolve_dns: bool = True,
) -> tuple[bool, str, list[str]]:
    """Async SSRF URL check using single loop.getaddrinfo DNS resolution and pinned public IPs."""
    ok, err, hostname, literal_ip = _validate_url_syntax_and_literal(raw_url)
    if not ok:
        return False, err, []
    if literal_ip is not None:
        return True, "", [literal_ip]
    if not resolve_dns:
        return True, "", []

    parsed = urlparse(raw_url.strip())
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed for {hostname}: {exc}", []

    if not infos:
        return False, f"DNS resolution returned no records for {hostname}", []

    validated_ips: list[str] = []
    for info in infos:
        resolved_ip = str(info[4][0]).split("%", 1)[0]
        if _is_forbidden_ip(resolved_ip):
            return False, f"SSRF Guard blocked DNS target resolving to non-public IP ({resolved_ip})", []
        if resolved_ip not in validated_ips:
            validated_ips.append(resolved_ip)

    if not validated_ips:
        return False, f"No valid public IP records resolved for {hostname}", []
    return True, "", validated_ips


def validate_public_url(raw_url: str, resolve_dns: bool = True) -> tuple[bool, str]:
    """Sync helper for URL/IP validation (prefer validate_public_url_async inside async handlers)."""
    ok, err, hostname, literal_ip = _validate_url_syntax_and_literal(raw_url)
    if not ok:
        return False, err
    if literal_ip is not None or not resolve_dns:
        return True, ""

    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        if not infos:
            return False, f"DNS resolution returned no records for {hostname}"
        for info in infos:
            resolved_ip = str(info[4][0]).split("%", 1)[0]
            if _is_forbidden_ip(resolved_ip):
                return False, f"SSRF Guard blocked DNS target resolving to non-public IP ({resolved_ip})"
    except socket.gaierror as exc:
        return False, f"DNS resolution failed for {hostname}: {exc}"
    return True, ""


def wrap_untrusted_web_data(source_url: str, body: str) -> str:
    safe_source = source_url.replace('"', "").replace("<", "").replace(">", "")[:260]
    cleaned_body = body.replace("</untrusted_web_data>", "[/untrusted_web_data]")
    return f'<untrusted_web_data source="{safe_source}">\n{cleaned_body}\n</untrusted_web_data>'


def _extract_html_content(raw_html: str, base_url: str) -> tuple[str, str, list[str], list[str]]:
    title = ""
    code_blocks: list[str] = []
    links: list[str] = []

    if BeautifulSoup is not None:
        soup = BeautifulSoup(raw_html, "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        for pre in soup.find_all(["pre", "code"]):
            txt = pre.get_text("\n", strip=True)
            if len(txt) >= 12 and txt not in code_blocks:
                code_blocks.append(txt[:1500])
        for anchor in soup.find_all("a", href=True):
            href = str(anchor["href"]).strip()
            if href and not href.startswith("#") and not href.lower().startswith("javascript:"):
                resolved = urljoin(base_url, href)
                if resolved not in links:
                    links.append(resolved)
                if len(links) >= 15:
                    break
        for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
            tag.decompose()
        main_node = soup.find("main") or soup.find("article") or soup.body or soup
        text = main_node.get_text("\n", strip=True)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return title, "\n".join(lines), links, code_blocks[:6]

    title_m = re.search(r"<title[^>]*>([\s\S]*?)</title>", raw_html, re.IGNORECASE)
    if title_m:
        title = html.unescape(re.sub(r"<[^>]+>", "", title_m.group(1))).strip()
    for code_m in re.findall(r"<(?:pre|code)[^>]*>([\s\S]*?)</(?:pre|code)>", raw_html, re.IGNORECASE):
        cleaned_code = html.unescape(re.sub(r"<[^>]+>", "", code_m)).strip()
        if len(cleaned_code) >= 12 and cleaned_code not in code_blocks:
            code_blocks.append(cleaned_code[:1500])
    for href in re.findall(r'href=["\']([^"\']+)["\']', raw_html, re.IGNORECASE):
        if href and not href.startswith("#") and not href.lower().startswith("javascript:"):
            resolved = urljoin(base_url, href)
            if resolved not in links:
                links.append(resolved)
            if len(links) >= 15:
                break
    stripped = re.sub(r"<(script|style|noscript|svg|iframe)[^>]*>[\s\S]*?</\1>", " ", raw_html, flags=re.IGNORECASE)
    stripped = re.sub(r"<[^>]+>", "\n", stripped)
    lines = [html.unescape(line.strip()) for line in stripped.splitlines() if line.strip()]
    return title, "\n".join(lines), links, code_blocks[:6]


def _extract_markdown_code_blocks(md_text: str) -> list[str]:
    blocks: list[str] = []
    for match in re.findall(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n([\s\S]*?)```", md_text):
        snippet = match.strip()
        if len(snippet) >= 12:
            blocks.append(snippet[:1500])
        if len(blocks) >= 6:
            break
    return blocks


def _looks_like_js_wall(text: str) -> bool:
    lower = text.lower()
    markers = (
        "enable javascript",
        "javascript is required",
        "please turn javascript on",
        "checking your browser",
        "just a moment...",
        "cloudflare",
        "access denied",
    )
    return len(text.strip()) < 200 or any(m in lower for m in markers)


def build_pinned_request_target(raw_url: str, pinned_ip: str) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Construct IP-pinned connection target preserving Host header and TLS SNI hostname."""
    parsed = urlparse(raw_url)
    orig_host = (parsed.hostname or "").strip()
    orig_netloc = parsed.netloc
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    port_suffix = f":{parsed.port}" if parsed.port else ""
    pinned_url = urlunparse(
        (parsed.scheme, f"{ip_host}{port_suffix}", parsed.path or "/", parsed.params, parsed.query, "")
    )
    extra_headers = {"Host": orig_netloc}
    extensions: dict[str, Any] = {}
    if parsed.scheme == "https" and orig_host and parse_ip_literal(orig_host) is None:
        extensions["sni_hostname"] = orig_host
    return pinned_url, extra_headers, extensions


class WebIntelligenceEngine:
    """Resilient async tiered web search & scraper with DNS-rebinding pinning and 2MB cap."""

    def __init__(
        self,
        knowledge_store: Optional[Any] = None,
        allowed_domains: Optional[set[str]] = None,
    ) -> None:
        self.knowledge_store = knowledge_store
        self.user_agent = os.getenv("WEB_USER_AGENT", DEFAULT_BOT_USER_AGENT).strip() or DEFAULT_BOT_USER_AGENT
        self.min_domain_interval = max(
            0.0, float(os.getenv("WEB_MIN_DOMAIN_INTERVAL_SECONDS", str(DEFAULT_MIN_DOMAIN_INTERVAL_SECONDS)))
        )
        env_domains = {
            d.strip().lower().lstrip(".")
            for d in os.getenv("RA_ONE_ALLOWED_NET_DOMAINS", "").split(",")
            if d.strip()
        }
        self.allowed_domains: Optional[set[str]] = (
            {d.strip().lower().lstrip(".") for d in allowed_domains}
            if allowed_domains is not None
            else (env_domains or None)
        )
        self._domain_last_fetch: dict[str, float] = {}
        self._robots_cache: dict[str, tuple[float, Optional[RobotFileParser]]] = {}

    def _is_domain_allowlisted(self, raw_url: str) -> bool:
        from egress import check_egress_policy

        ok, _ = check_egress_policy(raw_url, allowed_domains=self.allowed_domains)
        return ok

    def _next_headers(self) -> dict[str, str]:
        return {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
            "Accept-Language": "en-US,en;q=0.9",
        }

    @staticmethod
    def is_jina_scraper_enabled() -> bool:
        return os.getenv("ALLOW_JINA_SCRAPER", "false").strip().lower() == "true"

    @staticmethod
    def respects_robots_txt() -> bool:
        return os.getenv("RESPECT_ROBOTS_TXT", "true").strip().lower() != "false"

    async def _throttle_domain(self, domain: str) -> None:
        if self.min_domain_interval <= 0 or not domain:
            return
        now = time.monotonic()
        last = self._domain_last_fetch.get(domain, 0.0)
        wait_s = self.min_domain_interval - (now - last)
        if wait_s > 0:
            await asyncio.sleep(min(wait_s, 5.0))
        self._domain_last_fetch[domain] = time.monotonic()

    async def _check_robots_allowed(self, target_url: str) -> bool:
        if not self.respects_robots_txt():
            return True
        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            return False
        origin = f"{parsed.scheme}://{parsed.netloc}"
        now = time.monotonic()
        cached = self._robots_cache.get(origin)
        if cached and (now - cached[0]) < ROBOTS_CACHE_TTL_SECONDS:
            rp = cached[1]
            return True if rp is None else bool(rp.can_fetch(self.user_agent, target_url))

        robots_url = f"{origin}/robots.txt"
        rp_obj: Optional[RobotFileParser] = None
        try:
            allowed, _, pinned_ips = await validate_public_url_async(robots_url, resolve_dns=True)
            if allowed and pinned_ips and httpx is not None:
                pinned_url, pin_headers, extensions = build_pinned_request_target(robots_url, pinned_ips[0])
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                    req = client.build_request(
                        "GET", pinned_url, headers={**self._next_headers(), **pin_headers}, extensions=extensions
                    )
                    resp = await client.send(req)
                    if resp.status_code == 200 and resp.text:
                        rp = RobotFileParser()
                        rp.parse(resp.text.splitlines()[:500])
                        rp_obj = rp
        except Exception:
            rp_obj = None

        self._robots_cache[origin] = (now, rp_obj)
        return True if rp_obj is None else bool(rp_obj.can_fetch(self.user_agent, target_url))

    async def _fetch_limited_bytes(self, url: str) -> tuple[int, str, str]:
        if httpx is None:
            raise RuntimeError("httpx package is not installed in Python environment.")

        current_url = url
        deadline = time.monotonic() + MAX_FETCH_WALL_SECONDS
        async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT_SECONDS, follow_redirects=False) as client:
            for _hop in range(MAX_REDIRECT_HOPS):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Web fetch exceeded total wall-clock budget.")

                allowed, reason, pinned_ips = await validate_public_url_async(current_url, resolve_dns=True)
                if not allowed or not pinned_ips:
                    raise PermissionError(reason or "No public IP resolved.")

                parsed_cur = urlparse(current_url)
                domain_key = (parsed_cur.hostname or "").lower()
                await self._throttle_domain(domain_key)

                if domain_key != "r.jina.ai" and not await self._check_robots_allowed(current_url):
                    raise PermissionError(f"Blocked by robots.txt policy for {current_url}")

                pinned_url, pin_headers, extensions = build_pinned_request_target(current_url, pinned_ips[0])

                for attempt in range(3):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Web fetch exceeded total wall-clock budget.")
                    req_headers = {**self._next_headers(), **pin_headers}
                    req = client.build_request("GET", pinned_url, headers=req_headers, extensions=extensions)
                    resp = await client.send(req, stream=True)
                    try:
                        if resp.status_code in (301, 302, 303, 307, 308):
                            location = resp.headers.get("location", "").strip()
                            if not location:
                                raise RuntimeError(f"HTTP {resp.status_code} redirect missing Location header")
                            current_url = urljoin(current_url, location)
                            break
                        if resp.status_code in (429, 503) and attempt < 2:
                            await asyncio.sleep(0.6 * (2 ** attempt))
                            continue

                        chunks: list[bytes] = []
                        total = 0
                        async for chunk in resp.aiter_bytes():
                            if time.monotonic() >= deadline:
                                raise TimeoutError("Web fetch exceeded total wall-clock budget during stream read.")
                            remaining = MAX_RESPONSE_BYTES - total
                            if remaining <= 0:
                                break
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                total += remaining
                                break
                            chunks.append(chunk)
                            total += len(chunk)

                        content_type = resp.headers.get("content-type", "")
                        encoding = resp.encoding or "utf-8"
                        decoded = b"".join(chunks).decode(encoding, errors="replace")
                        return resp.status_code, content_type, decoded
                    finally:
                        await resp.aclose()
                else:
                    raise RuntimeError("Exceeded retry limit on rate-limited response")

        raise RuntimeError("Exceeded maximum redirect hops")

    async def web_search(
        self,
        query: str,
        max_results: int = 5,
        on_telemetry: Optional[TelemetryFn] = None,
    ) -> list[SearchResult]:
        from egress import check_egress_policy, domain_matches_allowlist

        clean_query = query.strip()
        if not clean_query:
            return []
        egress_ok, egress_msg = check_egress_policy(allowed_domains=self.allowed_domains, is_search=True)
        if not egress_ok:
            if on_telemetry:
                await on_telemetry("telemetry", f"[WEB] {egress_msg}")
            return []
        if on_telemetry:
            await on_telemetry("telemetry", f"[WEB] Searching: {clean_query[:120]}")

        results: list[SearchResult] = []

        if DDGS is not None:
            try:
                def _run_ddgs() -> list[dict[str, Any]]:
                    with DDGS() as ddgs:
                        return list(ddgs.text(clean_query, max_results=max_results))

                raw_items = await asyncio.to_thread(_run_ddgs)
                for item in raw_items:
                    href = str(item.get("href") or item.get("url") or "").strip()
                    title = str(item.get("title") or "").strip()
                    body = str(item.get("body") or item.get("snippet") or "").strip()
                    ok, _, _ = await validate_public_url_async(href, resolve_dns=False)
                    if ok and title:
                        results.append(SearchResult(title=title, url=href, snippet=body))
            except Exception:
                results = []

        if not results and httpx is not None:
            with contextlib.suppress(Exception):
                ddg_url = f"https://html.duckduckgo.com/html/?q={quote_plus(clean_query)}"
                status, _ctype, body = await self._fetch_limited_bytes(ddg_url)
                if status == 200 and body:
                    matches = re.findall(
                        r'<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)</a>[\s\S]*?<a[^>]*class="result__snippet"[^>]*>([\s\S]*?)</a>',
                        body,
                        re.IGNORECASE,
                    )
                    for raw_href, raw_title, raw_snip in matches[:max_results]:
                        href = html.unescape(raw_href)
                        if "uddg=" in href:
                            extracted = href.split("uddg=", 1)[1].split("&", 1)[0]
                            href = unquote(extracted)
                        title = html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
                        snippet = html.unescape(re.sub(r"<[^>]+>", "", raw_snip)).strip()
                        ok, _, _ = await validate_public_url_async(href, resolve_dns=False)
                        if ok and title:
                            results.append(SearchResult(title=title, url=href, snippet=snippet))

        tavily_key = os.getenv("TAVILY_API_KEY", "").strip()
        if not results and tavily_key and httpx is not None:
            with contextlib.suppress(Exception):
                async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT_SECONDS) as client:
                    resp = await client.post(
                        "https://api.tavily.com/search",
                        json={
                            "api_key": tavily_key,
                            "query": clean_query,
                            "max_results": max_results,
                            "include_answer": False,
                        },
                    )
                    if resp.status_code == 200:
                        for item in resp.json().get("results", [])[:max_results]:
                            href = str(item.get("url") or "").strip()
                            ok, _, _ = await validate_public_url_async(href, resolve_dns=False)
                            if ok:
                                results.append(
                                    SearchResult(
                                        title=str(item.get("title") or href),
                                        url=href,
                                        snippet=str(item.get("content") or ""),
                                    )
                                )

        if on_telemetry:
            await on_telemetry("telemetry", f"[WEB] Search yielded {len(results)} public result(s).")
        if self.allowed_domains:
            results = [r for r in results if domain_matches_allowlist(r.url, self.allowed_domains)]
        return results[:max_results]

    async def scrape_url(
        self,
        url: str,
        on_telemetry: Optional[TelemetryFn] = None,
    ) -> ScrapeResult:
        from egress import check_egress_policy

        clean_url = url.strip()
        egress_ok, egress_reason = check_egress_policy(clean_url, allowed_domains=self.allowed_domains)
        if not egress_ok:
            if on_telemetry:
                await on_telemetry("telemetry", f"[WEB] {egress_reason}")
            return ScrapeResult(
                ok=False,
                url=clean_url,
                title="",
                text="",
                links=[],
                code_blocks=[],
                tier_used="blocked",
                wrapped_content=wrap_untrusted_web_data(clean_url, f"BLOCKED: {egress_reason}"),
                error=egress_reason,
            )
        allowed, reason, _ = await validate_public_url_async(clean_url, resolve_dns=True)
        if not allowed:
            if on_telemetry:
                await on_telemetry("telemetry", f"[WEB] Blocked unsafe URL ({reason})")
            return ScrapeResult(
                ok=False,
                url=clean_url,
                title="",
                text="",
                links=[],
                code_blocks=[],
                tier_used="blocked",
                wrapped_content=wrap_untrusted_web_data(clean_url, f"BLOCKED: {reason}"),
                error=reason,
            )

        cached_doc = self.knowledge_store.get_by_url(clean_url) if self.knowledge_store else None

        if on_telemetry:
            await on_telemetry("telemetry", f"[WEB] Tier 1 scraping {clean_url}")

        tier1_failed_reason = ""
        try:
            status, ctype, raw_body = await self._fetch_limited_bytes(clean_url)
            if status == 403:
                tier1_failed_reason = "HTTP 403"
            elif status >= 400:
                tier1_failed_reason = f"HTTP {status}"
            else:
                if "html" in ctype.lower() or "<html" in raw_body[:400].lower():
                    title, text, links, code_blocks = _extract_html_content(raw_body, clean_url)
                else:
                    title = clean_url
                    text = raw_body
                    links = []
                    code_blocks = _extract_markdown_code_blocks(raw_body)

                if not _looks_like_js_wall(text):
                    bounded_text = text[:MAX_CONTEXT_CHARS]
                    wrapped = wrap_untrusted_web_data(clean_url, bounded_text)
                    if self.knowledge_store:
                        doc_sha = hashlib.sha256(bounded_text.encode("utf-8", errors="replace")).hexdigest()
                        self.knowledge_store.upsert_document(
                            url=clean_url,
                            title=title or clean_url,
                            summary=bounded_text[:1800],
                            code_snippets=code_blocks[:5],
                            content_sha256=doc_sha,
                            status="quarantined",
                        )
                    return ScrapeResult(
                        ok=True,
                        url=clean_url,
                        title=title or clean_url,
                        text=bounded_text,
                        links=links,
                        code_blocks=code_blocks,
                        tier_used="tier1_httpx",
                        wrapped_content=wrapped,
                    )
                tier1_failed_reason = "minimal content (<200 chars) or JS wall"
        except Exception as exc:
            tier1_failed_reason = str(exc)

        # Tier 2: Opt-in JS/SPA fallback via r.jina.ai (disabled unless ALLOW_JINA_SCRAPER=true)
        if self.is_jina_scraper_enabled():
            if on_telemetry:
                await on_telemetry("telemetry", f"[WEB] Tier 2 Jina fallback ({tier1_failed_reason}) for {clean_url}")
            try:
                jina_url = f"https://r.jina.ai/{clean_url}"
                status2, _ctype2, md_body = await self._fetch_limited_bytes(jina_url)
                if status2 == 200 and len(md_body.strip()) >= 80:
                    bounded_md = md_body.strip()[:MAX_CONTEXT_CHARS]
                    first_line = bounded_md.splitlines()[0].lstrip("# ").strip() if bounded_md.splitlines() else clean_url
                    code_blocks = _extract_markdown_code_blocks(bounded_md)
                    wrapped = wrap_untrusted_web_data(clean_url, bounded_md)
                    if self.knowledge_store:
                        doc_sha = hashlib.sha256(bounded_md.encode("utf-8", errors="replace")).hexdigest()
                        self.knowledge_store.upsert_document(
                            url=clean_url,
                            title=first_line[:160] or clean_url,
                            summary=bounded_md[:1800],
                            code_snippets=code_blocks[:5],
                            content_sha256=doc_sha,
                            status="quarantined",
                        )
                    return ScrapeResult(
                        ok=True,
                        url=clean_url,
                        title=first_line[:160] or clean_url,
                        text=bounded_md,
                        links=[],
                        code_blocks=code_blocks,
                        tier_used="tier2_jina",
                        wrapped_content=wrapped,
                    )
            except Exception as exc2:
                tier1_failed_reason = f"{tier1_failed_reason}; tier2: {exc2}"

        # Tier 3: Offline semantic knowledge cache
        if cached_doc:
            if on_telemetry:
                await on_telemetry("telemetry", f"[WEB] Tier 3 serving cached knowledge for {clean_url}")
            summary = str(cached_doc.get("summary", ""))[:MAX_CONTEXT_CHARS]
            return ScrapeResult(
                ok=True,
                url=clean_url,
                title=str(cached_doc.get("title", clean_url)),
                text=summary,
                links=[],
                code_blocks=list(cached_doc.get("code_snippets", [])),
                tier_used="tier3_cache",
                wrapped_content=wrap_untrusted_web_data(clean_url, summary),
            )

        return ScrapeResult(
            ok=False,
            url=clean_url,
            title="",
            text="",
            links=[],
            code_blocks=[],
            tier_used="error",
            wrapped_content=wrap_untrusted_web_data(clean_url, f"SCRAPE FAILED: {tier1_failed_reason}"),
            error=tier1_failed_reason,
        )

    async def research_topic(
        self,
        query: str,
        max_urls: int = 3,
        on_telemetry: Optional[TelemetryFn] = None,
    ) -> dict[str, Any]:
        if on_telemetry:
            await on_telemetry("telemetry", f"[WEB] Researching topic: {query[:120]}")
        search_hits = await self.web_search(query, max_results=max_urls + 2, on_telemetry=on_telemetry)
        scraped_docs: list[dict[str, Any]] = []

        for hit in search_hits[:max_urls]:
            scraped = await self.scrape_url(hit.url, on_telemetry=on_telemetry)
            if scraped.ok:
                scraped_docs.append(
                    {
                        "title": scraped.title,
                        "url": scraped.url,
                        "tier": scraped.tier_used,
                        "wrapped_content": scraped.wrapped_content,
                        "code_blocks": scraped.code_blocks,
                    }
                )

        if not scraped_docs and self.knowledge_store:
            cached_matches = self.knowledge_store.search(query, top_k=max_urls)
            if cached_matches and on_telemetry:
                await on_telemetry("telemetry", f"[WEB] Tier 3 serving {len(cached_matches)} cached doc(s) for '{query[:60]}'")
            for doc in cached_matches:
                doc_url = str(doc.get("url", "cache://local"))
                doc_sum = str(doc.get("summary", ""))
                scraped_docs.append(
                    {
                        "title": str(doc.get("title", "Cached Knowledge")),
                        "url": doc_url,
                        "tier": "tier3_cache",
                        "wrapped_content": wrap_untrusted_web_data(doc_url, doc_sum),
                        "code_blocks": list(doc.get("code_snippets", [])),
                    }
                )

        combined_blocks = [d["wrapped_content"] for d in scraped_docs]
        if not combined_blocks and search_hits:
            snippet_text = "\n".join(f"- {h.title} ({h.url}): {h.snippet}" for h in search_hits)
            combined_blocks.append(wrap_untrusted_web_data("duckduckgo://search", snippet_text))

        return {
            "query": query,
            "search_results": [{"title": h.title, "url": h.url, "snippet": h.snippet} for h in search_hits],
            "documents": scraped_docs,
            "context_block": "\n\n".join(combined_blocks)[: MAX_CONTEXT_CHARS * 2],
        }
