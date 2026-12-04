import json
import os
import threading
import time
from typing import Any, Optional

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from redaction import redact_data, redact_secrets


class TelemetryExporter:
    """Pillar 9 secret-free local JSONL execution & cost/outcome telemetry exporter."""

    def __init__(self, output_path: str = "data/telemetry_metrics.jsonl") -> None:
        self.output_path = os.path.abspath(output_path)
        self._lock = threading.Lock()

    def record_run(
        self,
        *,
        run_id: str,
        outcome: str,
        canonical_outcome: str,
        skill: str = "general",
        latency_ms: float = 0.0,
        tokens: int = 0,
        cost_usd: float = 0.0,
        error_class: str = "",
        extra: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ts": round(time.time(), 6),
            "run_id": redact_secrets(run_id),
            "outcome": redact_secrets(outcome),
            "canonical_outcome": redact_secrets(canonical_outcome),
            "skill": redact_secrets(skill),
            "latency_ms": round(max(0.0, float(latency_ms)), 3),
            "tokens": max(0, int(tokens)),
            "cost_usd": round(max(0.0, float(cost_usd)), 8),
            "error_class": redact_secrets(error_class)[:120],
        }
        if extra:
            payload["extra"] = redact_data(extra)
        safe_row = redact_data(payload)
        line = json.dumps(safe_row, separators=(",", ":"), sort_keys=True)

        parent = os.path.dirname(self.output_path)
        os.makedirs(parent, exist_ok=True)
        with self._lock:
            with open(self.output_path, "a+", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.write(line + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return safe_row

    def summarize(self) -> dict[str, Any]:
        if not os.path.isfile(self.output_path):
            return {"count": 0, "total_tokens": 0, "total_cost_usd": 0.0, "outcomes": {}, "skills": {}}
        count = 0
        total_tokens = 0
        total_cost = 0.0
        outcomes: dict[str, int] = {}
        skills: dict[str, int] = {}
        with open(self.output_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                s = raw.strip()
                if not s:
                    continue
                row = json.loads(s)
                count += 1
                total_tokens += int(row.get("tokens", 0))
                total_cost += float(row.get("cost_usd", 0.0))
                co = str(row.get("canonical_outcome") or row.get("outcome") or "unknown")
                outcomes[co] = outcomes.get(co, 0) + 1
                sk = str(row.get("skill") or "general")
                skills[sk] = skills.get(sk, 0) + 1
        return {
            "count": count,
            "total_tokens": total_tokens,
            "total_cost_usd": round(total_cost, 8),
            "outcomes": outcomes,
            "skills": skills,
        }

    def verify_zero_secrets(self, known_secrets: Optional[list[str]] = None) -> dict[str, Any]:
        if not os.path.isfile(self.output_path):
            return {"ok": True, "leaks": []}
        with open(self.output_path, "r", encoding="utf-8") as fh:
            content = fh.read()
        leaks: list[str] = []
        for sec in known_secrets or []:
            if sec and len(sec) >= 6 and sec in content:
                leaks.append("known_secret_present")
        if redact_secrets(content) != content:
            leaks.append("secret_pattern_detected")
        return {"ok": len(leaks) == 0, "leaks": leaks}
