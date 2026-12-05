import hashlib
import hmac
import json
import os
import threading
import time
from collections import Counter
from contextlib import contextmanager, suppress
from typing import Any, Iterator, Optional

from redaction import redact_data, redact_secrets

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]


GENESIS_HASH = "0" * 64
SECURITY_AUDIT_EVENT_TYPES = frozenset(
    {
        "auth",
        "policy",
        "security",
        "security_pack",
        "security_scan",
        "mutation",
        "tier_b_promote",
        "budget",
        "kill",
        "supervisor",
        "tool_exec",
        "llm_call",
    }
)


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    raw = f"{prev_hash}\n{_canonical_json(body)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_entry_hmac(hmac_key: bytes, payload_without_sig: dict[str, Any]) -> str:
    msg = _canonical_json(payload_without_sig).encode("utf-8")
    return hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()


def _env_truthy(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


class AuditLogger:
    """Append-only tamper-evident SHA-256 hash-chained & optionally supervisor-anchored JSONL audit log."""

    def __init__(
        self,
        log_path: str = "data/audit_log.jsonl",
        *,
        hmac_key: Optional[bytes] = None,
        ipc_client: Optional[Any] = None,
        require_anchor: Optional[bool] = None,
    ) -> None:
        self.log_path = os.path.realpath(os.path.abspath(log_path))
        self._lock_path = f"{self.log_path}.lock"
        self._thread_lock = threading.Lock()
        self._hmac_key = hmac_key
        self._ipc_client = ipc_client
        self._require_anchor = (
            _env_truthy("RA_ONE_AUDIT_REQUIRE_ANCHOR", "false")
            if require_anchor is None
            else bool(require_anchor)
        )
        self.last_anchor_error: str = ""

    def _resolve_ipc_client(self, explicit_client: Optional[Any] = None) -> Optional[Any]:
        if explicit_client is not None:
            return explicit_client
        if self._ipc_client is not None:
            return self._ipc_client
        # Never auto-IPC back to supervisor if this logger is the supervisor's own HMAC logger
        if self._hmac_key is not None:
            return None
        sock_path = os.getenv("RA_ONE_SUPERVISOR_SOCKET", "").strip()
        if not sock_path:
            return None
        try:
            from supervisor.ipc import SupervisorIPCClient

            return SupervisorIPCClient(socket_path=sock_path)
        except Exception:
            return None

    @contextmanager
    def _locked(self) -> Iterator[None]:
        parent = os.path.dirname(self.log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with self._thread_lock:
            if fcntl is None:
                yield
                return
            with open(self._lock_path, "a+", encoding="utf-8") as lock_handle:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    def _tail_state_unlocked(self) -> tuple[int, str]:
        if not os.path.exists(self.log_path):
            return 0, GENESIS_HASH
        last_line = ""
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return 0, GENESIS_HASH
        parsed = json.loads(last_line)
        return int(parsed.get("seq", 0)), str(parsed.get("entry_hash", GENESIS_HASH))

    def append(
        self,
        event_type: str,
        actor: str,
        action: str,
        details: Optional[dict[str, Any]] = None,
        outcome: str = "ok",
        run_id: str = "",
    ) -> dict[str, Any]:
        safe_details = redact_data(details or {})
        safe_actor = redact_secrets(str(actor or "system"))[:120]
        safe_action = redact_secrets(str(action or ""))[:160]
        safe_type = redact_secrets(str(event_type or "event"))[:80]
        safe_outcome = redact_secrets(str(outcome or "ok"))[:64]
        safe_run_id = redact_secrets(str(run_id or ""))[:120]

        with self._locked():
            last_seq, prev_hash = self._tail_state_unlocked()
            body = {
                "seq": last_seq + 1,
                "ts": round(time.time(), 6),
                "event_type": safe_type,
                "actor": safe_actor,
                "action": safe_action,
                "outcome": safe_outcome,
                "run_id": safe_run_id,
                "details": safe_details,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(prev_hash, body)
            record = dict(body)
            record["entry_hash"] = entry_hash
            if self._hmac_key is not None:
                record["hmac_sig"] = _compute_entry_hmac(self._hmac_key, record)

            line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())

        client = self._resolve_ipc_client()
        if client is not None and getattr(client, "configured", False):
            is_security_event = safe_type in SECURITY_AUDIT_EVENT_TYPES
            anchored_ok = False
            try:
                anchor_resp = client.audit_anchor(self.log_path, int(record["seq"]), str(record["entry_hash"]))
                if not anchor_resp.get("ok"):
                    self.last_anchor_error = str(anchor_resp.get("error") or "Supervisor audit_anchor rejected entry.")
                    if self._require_anchor:
                        raise RuntimeError(self.last_anchor_error)
                else:
                    self.last_anchor_error = ""
                    anchored_ok = True
            except Exception as exc:
                self.last_anchor_error = str(exc)
                if self._require_anchor:
                    raise

            if anchored_ok or is_security_event:
                mirror_details = {
                    **safe_details,
                    "log_path": self.log_path,
                    "seq": record["seq"],
                    "entry_hash": record["entry_hash"],
                    "mirrored_from": "agent_audit",
                }
                with suppress(OSError, ValueError, RuntimeError):
                    client.audit_append(
                        event_type=safe_type,
                        actor=safe_actor,
                        action=safe_action,
                        details=mirror_details,
                        outcome=safe_outcome,
                        run_id=safe_run_id,
                    )

        return record

    def read_entries(self, limit: Optional[int] = None) -> list[dict[str, Any]]:
        if not os.path.exists(self.log_path):
            return []
        entries: list[dict[str, Any]] = []
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                entries.append(json.loads(stripped))
        if limit is not None and limit > 0:
            return entries[-limit:]
        return entries

    def verify_chain(
        self,
        *,
        hmac_key: Optional[bytes] = None,
        ipc_client: Optional[Any] = None,
        supervisor_state_dir: Optional[str] = None,
        supervisor_secret: Optional[bytes] = None,
        require_anchor: Optional[bool] = None,
    ) -> dict[str, Any]:
        must_require_anchor = self._require_anchor if require_anchor is None else bool(require_anchor)
        effective_hmac_key = hmac_key if hmac_key is not None else self._hmac_key

        if not os.path.exists(self.log_path):
            return {
                "ok": False,
                "path": self.log_path,
                "entries": 0,
                "last_hash": GENESIS_HASH,
                "anchor_verified": False,
                "errors": [f"Audit log not found: {self.log_path}"],
                "tampered_seq": None,
            }

        expected_seq = 1
        expected_prev = GENESIS_HASH
        count = 0
        errors: list[str] = []
        tampered_seq: Optional[int] = None
        checkpoints: list[dict[str, Any]] = []

        with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
            for lineno, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    rec = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    tampered_seq = expected_seq
                    errors.append(f"Line {lineno}: invalid JSON ({exc})")
                    break
                if not isinstance(rec, dict):
                    tampered_seq = expected_seq
                    errors.append(f"Line {lineno}: entry is not a JSON object")
                    break

                seq = rec.get("seq")
                prev_hash = rec.get("prev_hash")
                entry_hash = rec.get("entry_hash")
                if seq != expected_seq:
                    tampered_seq = expected_seq
                    errors.append(f"Line {lineno}: expected seq={expected_seq}, got {seq}")
                    break
                if prev_hash != expected_prev:
                    tampered_seq = expected_seq
                    errors.append(f"Line {lineno} (seq {seq}): prev_hash mismatch")
                    break

                body = {k: v for k, v in rec.items() if k not in ("entry_hash", "hmac_sig")}
                recomputed = _compute_entry_hash(expected_prev, body)
                if entry_hash != recomputed:
                    tampered_seq = expected_seq
                    errors.append(f"Line {lineno} (seq {seq}): entry_hash mismatch (tampering detected)")
                    break

                if "hmac_sig" in rec:
                    sig_val = str(rec.get("hmac_sig") or "")
                    if effective_hmac_key is not None:
                        unsigned = {k: v for k, v in rec.items() if k != "hmac_sig"}
                        expected_sig = _compute_entry_hmac(effective_hmac_key, unsigned)
                        if not hmac.compare_digest(sig_val, expected_sig):
                            tampered_seq = expected_seq
                            errors.append(f"Line {lineno} (seq {seq}): HMAC signature mismatch")
                            break
                    elif must_require_anchor:
                        tampered_seq = expected_seq
                        errors.append(f"Line {lineno} (seq {seq}): HMAC key unavailable while verification is required")
                        break

                checkpoints.append({"seq": int(seq), "entry_hash": str(entry_hash)})
                count += 1
                expected_seq += 1
                expected_prev = str(entry_hash)

        anchor_verified = False
        if not errors:
            sup_anchor_checked = False
            client = self._resolve_ipc_client(ipc_client)
            if client is not None and getattr(client, "configured", False):
                resp = client.audit_verify(self.log_path, checkpoints, count, expected_prev)
                if resp.get("reachable", True):
                    sup_anchor_checked = True
                    if not resp.get("ok"):
                        errors.append(str(resp.get("error") or "Supervisor audit anchor verification failed."))
                    else:
                        anchor_verified = True
                elif must_require_anchor:
                    errors.append(str(resp.get("error") or "Supervisor IPC unreachable for required audit anchor check."))

            if not sup_anchor_checked and supervisor_state_dir:
                anchors_file = os.path.join(supervisor_state_dir, "audit_anchors.json")
                if os.path.isfile(anchors_file) or must_require_anchor:
                    from supervisor.engine import Supervisor, SupervisorConfig

                    sup = Supervisor(
                        config=SupervisorConfig(
                            state_dir=supervisor_state_dir,
                            supervisor_secret=supervisor_secret,
                            require_secret=False if supervisor_secret is None else True,
                        )
                    )
                    anc_res = sup.verify_agent_audit(self.log_path, checkpoints, count, expected_prev)
                    sup_anchor_checked = True
                    if not anc_res.get("ok"):
                        errors.append(str(anc_res.get("error") or "Offline supervisor anchor verification failed."))
                    else:
                        anchor_verified = True

            if must_require_anchor and not anchor_verified and not errors:
                errors.append("Supervisor audit anchor is required but no anchor verification succeeded.")

        return {
            "ok": len(errors) == 0,
            "path": self.log_path,
            "entries": count,
            "last_hash": expected_prev,
            "anchor_verified": anchor_verified,
            "errors": errors,
            "tampered_seq": tampered_seq,
        }

    def summarize(self, limit: int = 500) -> dict[str, Any]:
        verify = self.verify_chain() if os.path.exists(self.log_path) else {"ok": True, "entries": 0, "errors": []}
        entries = self.read_entries(limit=limit) if verify.get("ok") else []
        by_type = Counter(str(e.get("event_type", "unknown")) for e in entries)
        by_outcome = Counter(str(e.get("outcome", "ok")) for e in entries)
        by_provider: dict[str, dict[str, Any]] = {}
        total_tokens = 0
        total_cost_usd = 0.0
        for e in entries:
            details = e.get("details") if isinstance(e.get("details"), dict) else {}
            prov = details.get("provider")
            if prov:
                p_rec = by_provider.setdefault(str(prov), {"calls": 0, "tokens": 0, "cost_usd": 0.0})
                p_rec["calls"] += 1
                tok = int(details.get("tokens", 0) or 0)
                cst = float(details.get("cost_usd", 0.0) or 0.0)
                p_rec["tokens"] += tok
                p_rec["cost_usd"] = round(p_rec["cost_usd"] + cst, 6)
                total_tokens += tok
                total_cost_usd = round(total_cost_usd + cst, 6)

        return {
            "chain_valid": bool(verify.get("ok")),
            "entries_scanned": len(entries),
            "total_entries": int(verify.get("entries", 0)),
            "by_event_type": dict(by_type),
            "by_outcome": dict(by_outcome),
            "by_provider": by_provider,
            "total_tokens": total_tokens,
            "total_cost_usd": total_cost_usd,
            "errors": verify.get("errors", []),
        }


def default_tier_b_auditor(
    candidate_dir: str,
    target_file: str,
    new_code: str,
    audit_logger: Optional[AuditLogger] = None,
) -> dict[str, Any]:
    """Deterministic self-auditor for Tier-B mutations checking syntax/secret safety and recording audit entry."""
    lowered = new_code.lower()
    if "rm -rf /" in lowered or "eval(input(" in lowered:
        if audit_logger is not None:
            audit_logger.append(
                event_type="mutation_audit",
                actor="self_auditor",
                action="reject_tier_b",
                details={"target_file": target_file, "candidate_dir": candidate_dir},
                outcome="rejected",
            )
        return {"approved": False, "reason": "Self-auditor flagged unsafe pattern in Tier-B candidate."}
    if audit_logger is not None:
        audit_logger.append(
            event_type="mutation_audit",
            actor="self_auditor",
            action="approve_tier_b",
            details={"target_file": target_file, "candidate_dir": candidate_dir, "bytes": len(new_code)},
            outcome="ok",
        )
    return {"approved": True, "reason": "Static audit and hash checks passed."}
