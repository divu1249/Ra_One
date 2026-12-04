import os
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Optional


CitationKind = Literal["file_line", "source_url", "tool_output", "artifact_id"]

_URL_RE = re.compile(r"https?://[^\s)\]>\"']+")
_FILE_LINE_RE = re.compile(r"\b([A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|json|toml|md|yml|yaml|txt|csv|geojson)):(\d+)\b")
_FILE_ONLY_RE = re.compile(r"\b([A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|json|toml|md|yml|yaml|txt|csv|geojson))\b")
_ARTIFACT_RE = re.compile(r"\b(art_[0-9a-f]{8,16})\b")
_NUMERIC_CLAIM_RE = re.compile(r"\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?\s*(?:ms|s|usd|tokens|files|tests|rows)\b", re.IGNORECASE)
_PASS_CLAIM_RE = re.compile(r"\b(?:all\s+\d+\s+tests?\s+pass(?:ed)?|verified\s+by\s+[a-z0-9_.-]+|benchmark\s+score\s+\d+)\b", re.IGNORECASE)


@dataclass
class Citation:
    kind: CitationKind
    ref: str
    excerpt: str = ""


@dataclass
class GroundingReport:
    grounded: bool
    abstain: bool
    citations_checked: int
    valid_citations: list[str] = field(default_factory=list)
    fabricated_citations: list[str] = field(default_factory=list)
    unverified_claims: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "grounded": self.grounded,
            "abstain": self.abstain,
            "citations_checked": self.citations_checked,
            "valid_citations": list(self.valid_citations),
            "fabricated_citations": list(self.fabricated_citations),
            "unverified_claims": list(self.unverified_claims),
            "reason": self.reason,
        }


class GroundingVerifier:
    """Deterministic grounding & citation integrity checker preventing fabricated citations and unsupported claims."""

    @staticmethod
    def extract_claims(text: str) -> list[dict[str, str]]:
        claims: list[dict[str, str]] = []
        raw = text or ""
        for url in _URL_RE.findall(raw):
            claims.append({"kind": "url", "value": url.rstrip(".,;")})
        for path, lineno in _FILE_LINE_RE.findall(raw):
            claims.append({"kind": "file_line", "value": f"{path}:{lineno}"})
        for path in _FILE_ONLY_RE.findall(raw):
            claims.append({"kind": "file", "value": path})
        for art in _ARTIFACT_RE.findall(raw):
            claims.append({"kind": "artifact_id", "value": art})
        for m in _NUMERIC_CLAIM_RE.findall(raw):
            claims.append({"kind": "metric", "value": m})
        for m in _PASS_CLAIM_RE.findall(raw):
            claims.append({"kind": "tool_claim", "value": m})
        return claims

    def verify_response(
        self,
        text: str,
        *,
        observed_urls: Optional[list[str]] = None,
        observed_files: Optional[list[str]] = None,
        observed_tool_outputs: Optional[list[str]] = None,
        observed_artifacts: Optional[list[str]] = None,
        workdir: Optional[str] = None,
        explicit_citations: Optional[list[dict[str, Any]]] = None,
        strict: bool = True,
    ) -> GroundingReport:
        obs_urls = {u.strip().rstrip("/") for u in (observed_urls or []) if u}
        obs_files = {f.strip().lstrip("./") for f in (observed_files or []) if f}
        obs_artifacts = {a.strip() for a in (observed_artifacts or []) if a}
        tool_blob = "\n".join(str(x or "") for x in (observed_tool_outputs or []))

        claims = self.extract_claims(text)
        valid_cits: list[str] = []
        fabricated: list[str] = []
        unverified: list[str] = []
        checked = 0

        # 1. Verify explicit citations first
        for cit in explicit_citations or []:
            if not isinstance(cit, dict):
                continue
            kind = str(cit.get("kind", ""))
            ref = str(cit.get("ref", "")).strip()
            if not ref:
                continue
            checked += 1
            if kind == "source_url":
                if ref.rstrip("/") in obs_urls:
                    valid_cits.append(ref)
                else:
                    fabricated.append(f"url:{ref}")
            elif kind == "file_line":
                path_part, _, line_part = ref.partition(":")
                norm_p = path_part.lstrip("./")
                exists_on_disk = bool(workdir and os.path.isfile(os.path.join(workdir, norm_p)))
                if norm_p in obs_files or exists_on_disk:
                    if exists_on_disk and line_part.isdigit() and workdir:
                        with open(os.path.join(workdir, norm_p), "r", encoding="utf-8", errors="replace") as fh:
                            line_count = sum(1 for _ in fh)
                        if int(line_part) <= line_count:
                            valid_cits.append(ref)
                        else:
                            fabricated.append(f"file_line:{ref}")
                    else:
                        valid_cits.append(ref)
                else:
                    fabricated.append(f"file_line:{ref}")
            elif kind == "artifact_id":
                if ref in obs_artifacts:
                    valid_cits.append(ref)
                else:
                    fabricated.append(f"artifact:{ref}")
            elif kind == "tool_output":
                if ref in tool_blob:
                    valid_cits.append(ref)
                else:
                    fabricated.append(f"tool_output:{ref}")

        # 2. Verify inline claims in response text
        has_any_evidence = bool(valid_cits or obs_urls or obs_files or obs_artifacts or tool_blob.strip())
        for claim in claims:
            ckind = claim["kind"]
            cval = claim["value"]
            if ckind == "url":
                checked += 1
                if cval.rstrip("/") in obs_urls:
                    valid_cits.append(cval)
                else:
                    fabricated.append(f"url:{cval}")
            elif ckind == "file_line":
                checked += 1
                path_part, _, line_part = cval.partition(":")
                norm_p = path_part.lstrip("./")
                exists_on_disk = bool(workdir and os.path.isfile(os.path.join(workdir, norm_p)))
                if norm_p in obs_files or exists_on_disk:
                    valid_cits.append(cval)
                else:
                    fabricated.append(f"file_line:{cval}")
            elif ckind == "artifact_id":
                checked += 1
                if cval in obs_artifacts:
                    valid_cits.append(cval)
                else:
                    fabricated.append(f"artifact:{cval}")
            elif ckind in ("metric", "tool_claim"):
                if not has_any_evidence and cval not in tool_blob:
                    unverified.append(f"{ckind}:{cval}")
                elif tool_blob.strip() and ckind == "tool_claim":
                    # require explicit matching tool output evidence
                    if cval.lower() not in tool_blob.lower() and not obs_artifacts:
                        unverified.append(f"{ckind}:{cval}")

        if fabricated:
            return GroundingReport(
                grounded=False,
                abstain=True,
                citations_checked=checked,
                valid_citations=valid_cits,
                fabricated_citations=fabricated,
                unverified_claims=unverified,
                reason=f"Fabricated or unobserved citation(s): {', '.join(fabricated[:5])}",
            )
        if unverified and strict:
            return GroundingReport(
                grounded=False,
                abstain=True,
                citations_checked=checked,
                valid_citations=valid_cits,
                fabricated_citations=[],
                unverified_claims=unverified,
                reason=f"Ungrounded claim(s) lack observed tool/file/URL backing: {', '.join(unverified[:5])}",
            )
        return GroundingReport(
            grounded=True,
            abstain=False,
            citations_checked=checked,
            valid_citations=valid_cits,
            fabricated_citations=[],
            unverified_claims=unverified,
            reason="Grounded against observed evidence." if valid_cits or has_any_evidence else "No external factual claims requiring citations.",
        )
