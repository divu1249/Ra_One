import os
from typing import Iterable, Literal, Optional
from urllib.parse import urlparse

NetMode = Literal["strict", "open-research"]

SEARCH_BACKEND_DOMAINS: tuple[str, ...] = (
    "html.duckduckgo.com",
    "duckduckgo.com",
    "api.tavily.com",
)


def get_net_mode(explicit: Optional[str] = None) -> NetMode:
    raw = (explicit if explicit is not None else os.getenv("RA_ONE_NET_MODE", "strict")).strip().lower()
    if raw == "open-research":
        return "open-research"
    return "strict"


def parse_allowed_domains(domains: Optional[Iterable[str]] = None) -> tuple[str, ...]:
    if domains is not None:
        raw_items = domains
    else:
        raw_items = os.getenv("RA_ONE_ALLOWED_NET_DOMAINS", "").split(",")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        dom = str(item or "").strip().lower().lstrip(".")
        if dom and dom not in seen:
            seen.add(dom)
            cleaned.append(dom)
    return tuple(cleaned)


def domain_matches_allowlist(url_or_host: str, allowed_domains: Iterable[str]) -> bool:
    doms = tuple(str(d).strip().lower().lstrip(".") for d in allowed_domains if str(d).strip())
    if not doms:
        return False
    raw = (url_or_host or "").strip()
    if "://" in raw:
        host = (urlparse(raw).hostname or "").strip().rstrip(".").lower()
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in doms)


def check_egress_policy(
    url: Optional[str] = None,
    allowed_domains: Optional[Iterable[str]] = None,
    net_mode: Optional[str] = None,
    is_search: bool = False,
) -> tuple[bool, str]:
    """Unified fail-closed egress gate for all web/HTTP tools and HTTP verifiers."""
    mode = get_net_mode(net_mode)
    doms = parse_allowed_domains(allowed_domains)

    if mode == "strict" and not doms:
        return (
            False,
            "POLICY DENIED (strict egress): RA_ONE_ALLOWED_NET_DOMAINS is empty under RA_ONE_NET_MODE=strict.",
        )

    if is_search:
        if mode == "open-research":
            return True, "open-research"
        # In strict mode, search backends themselves must be allowlisted (e.g. duckduckgo.com / api.tavily.com)
        if any(domain_matches_allowlist(backend, doms) for backend in SEARCH_BACKEND_DOMAINS):
            return True, "strict_search_allowlisted"
        return (
            False,
            "POLICY DENIED (strict egress): search backend domains (duckduckgo.com / api.tavily.com) are not in allowed domains.",
        )

    clean_url = (url or "").strip()
    if not clean_url:
        return False, "Egress target URL is empty."

    if doms and not domain_matches_allowlist(clean_url, doms):
        return (
            False,
            f"POLICY DENIED (egress allowlist): '{clean_url}' is outside allowed domains {list(doms)}.",
        )

    return True, mode
