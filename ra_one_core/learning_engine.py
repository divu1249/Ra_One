import asyncio
import hashlib
import json
import os
import re
import tempfile
import time
from typing import Any, Optional

from mutation_engine import MutationEngine
from sandbox import run_python_sandbox


TOOL_NAME_PATTERN = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{1,48}$")


class KnowledgeStore:
    """Semantic web cache & distilled episodic rules persisted to knowledge_store.json."""

    def __init__(self, store_path: str = "data/knowledge_store.json") -> None:
        self.store_path = store_path
        self._data: dict[str, Any] = {"documents": [], "rules": [], "next_rule_id": 1}
        self._loaded = False
        self.last_load_error: Optional[str] = None

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        if os.path.exists(self.store_path):
            try:
                with open(self.store_path, "r", encoding="utf-8") as handle:
                    parsed = json.load(handle)
                if not isinstance(parsed, dict):
                    raise ValueError("KnowledgeStore root must be a JSON object.")
                rules = list(parsed.get("rules", []))
                max_existing_id = max((int(r.get("id", 0)) for r in rules if isinstance(r, dict)), default=0)
                stored_next = int(parsed.get("next_rule_id", max_existing_id + 1))
                self._data = {
                    "documents": list(parsed.get("documents", [])),
                    "rules": rules,
                    "next_rule_id": max(stored_next, max_existing_id + 1),
                }
            except Exception as exc:
                quarantine = f"{self.store_path}.corrupt.{int(time.time() * 1000)}"
                try:
                    os.replace(self.store_path, quarantine)
                except OSError:
                    quarantine = self.store_path
                self.last_load_error = f"Quarantined corrupt knowledge store to '{quarantine}': {exc}"
                self._data = {"documents": [], "rules": [], "next_rule_id": 1}
        self._loaded = True

    def _persist(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.store_path))
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".tmp_ks_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.store_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError as cleanup_err:
                    _ = cleanup_err
            raise

    def upsert_document(
        self,
        url: str,
        title: str,
        summary: str,
        code_snippets: Optional[list[str]] = None,
        content_sha256: Optional[str] = None,
        status: str = "quarantined",
    ) -> dict[str, Any]:
        self._ensure_loaded()
        now = time.time()
        digest = content_sha256 or hashlib.sha256(summary.encode("utf-8", errors="replace")).hexdigest()
        doc = {
            "url": url,
            "title": title[:200],
            "summary": summary[:2500],
            "code_snippets": (code_snippets or [])[:6],
            "content_sha256": digest,
            "fetched_at": now,
            "status": "promoted" if status == "promoted" else "quarantined",
            "timestamp": now,
        }
        docs: list[dict[str, Any]] = self._data["documents"]
        for idx, existing in enumerate(docs):
            if existing.get("url") == url:
                docs[idx] = doc
                self._persist()
                return doc
        docs.append(doc)
        if len(docs) > 200:
            docs.pop(0)
        self._persist()
        return doc

    def get_by_url(self, url: str) -> Optional[dict[str, Any]]:
        self._ensure_loaded()
        for doc in reversed(self._data["documents"]):
            if doc.get("url") == url:
                return doc
        return None

    def search(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        self._ensure_loaded()
        tokens = set(re.findall(r"[a-z0-9_]{2,}", query.lower()))
        docs = self._data["documents"]
        if not docs:
            return []
        scored: list[tuple[int, float, dict[str, Any]]] = []
        for doc in docs:
            haystack = f"{doc.get('title', '')} {doc.get('url', '')} {doc.get('summary', '')}".lower()
            doc_tokens = set(re.findall(r"[a-z0-9_]{2,}", haystack))
            overlap = len(tokens & doc_tokens)
            if overlap > 0:
                scored.append((overlap, float(doc.get("timestamp", 0)), doc))
        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in scored[:top_k]]

    @staticmethod
    def _token_set(text: str) -> set[str]:
        return set(re.findall(r"[a-z0-9_]{2,}", (text or "").lower()))

    def record_rule(
        self,
        task_domain: str,
        error_signature: str,
        winning_strategy: str,
        source_urls: Optional[list[str]] = None,
        quarantined: Optional[bool] = None,
        provenance_hash: Optional[str] = None,
        verified_test_hash: Optional[str] = None,
    ) -> dict[str, Any]:
        self._ensure_loaded()
        urls = (source_urls or [])[:5]
        # Web-derived rules start quarantined until verified by an executable test
        is_quarantined = bool(urls) if quarantined is None else bool(quarantined)
        if error_signature in ("verified_run", "resolved_self_heal", "learned_tool") and verified_test_hash:
            is_quarantined = False

        # Semantic deduplication against existing rules in the same domain/signature
        cand_tokens = self._token_set(f"{error_signature} {winning_strategy}")
        for existing in self._data["rules"]:
            if existing.get("task_domain") != task_domain[:120]:
                continue
            ex_tokens = self._token_set(
                f"{existing.get('error_signature', '')} {existing.get('winning_strategy', '')}"
            )
            union = cand_tokens | ex_tokens
            jaccard = (len(cand_tokens & ex_tokens) / float(len(union))) if union else 0.0
            if jaccard >= 0.78:
                existing["timestamp"] = time.time()
                merged_urls = list(dict.fromkeys(list(existing.get("source_urls") or []) + urls))[:5]
                existing["source_urls"] = merged_urls
                self._persist()
                return {**existing, "deduplicated": True}

        rule_id = int(self._data.get("next_rule_id", 1))
        self._data["next_rule_id"] = rule_id + 1
        prov_digest = provenance_hash or hashlib.sha256(
            f"{','.join(urls)}|{winning_strategy}".encode("utf-8", errors="replace")
        ).hexdigest()
        now = time.time()
        rule = {
            "id": rule_id,
            "task_domain": task_domain[:120],
            "error_signature": error_signature[:180],
            "winning_strategy": winning_strategy[:800],
            "source_urls": urls,
            "provenance_hash": prov_digest,
            "status": "quarantined" if is_quarantined else "promoted",
            "verified_test_hash": verified_test_hash or "",
            "fetched_at": now,
            "timestamp": now,
        }
        self._data["rules"].append(rule)
        if len(self._data["rules"]) > 200:
            self._data["rules"].pop(0)
        self._persist()
        return rule

    def prune_expired(self, ttl_seconds: float = 86400.0 * 30.0, now_ts: Optional[float] = None) -> dict[str, int]:
        """Decay/TTL pruning of expired documents and stale non-pinned rules."""
        self._ensure_loaded()
        now = float(now_ts if now_ts is not None else time.time())
        cutoff = now - max(1.0, float(ttl_seconds))
        orig_docs = len(self._data["documents"])
        orig_rules = len(self._data["rules"])

        self._data["documents"] = [
            d for d in self._data["documents"]
            if float(d.get("timestamp", d.get("fetched_at", now))) >= cutoff
        ]
        self._data["rules"] = [
            r for r in self._data["rules"]
            if r.get("pinned") or float(r.get("timestamp", r.get("fetched_at", now))) >= cutoff
        ]
        pruned_docs = orig_docs - len(self._data["documents"])
        pruned_rules = orig_rules - len(self._data["rules"])
        if pruned_docs or pruned_rules:
            self._persist()
        return {"pruned_documents": pruned_docs, "pruned_rules": pruned_rules}

    def verify_replay_gate(
        self,
        rule_id: int,
        replay_fn: Optional[Any] = None,
        verify_code: Optional[str] = None,
        sandbox_timeout: int = 10,
    ) -> dict[str, Any]:
        """Deterministic replay gate required before promoting quarantined knowledge rules."""
        self._ensure_loaded()
        target_rule = None
        for r in self._data["rules"]:
            if int(r.get("id", 0)) == int(rule_id):
                target_rule = r
                break
        if target_rule is None:
            return {"ok": False, "error": f"Rule #{rule_id} not found."}

        if replay_fn is not None:
            outcome = replay_fn(dict(target_rule))
            passed = bool(outcome.get("passed")) if isinstance(outcome, dict) else bool(outcome)
            if not passed:
                return {"ok": False, "error": "Deterministic replay verification failed; rule stays quarantined."}

        if verify_code is not None and verify_code.strip():
            return self.promote_rule(
                rule_id=rule_id,
                verify_code=verify_code,
                sandbox_timeout=sandbox_timeout,
            )

        if replay_fn is None:
            return {"ok": False, "error": "Replay gate requires replay_fn or verify_code."}

        digest = hashlib.sha256(
            f"replay:{rule_id}:{target_rule.get('provenance_hash', '')}".encode("utf-8")
        ).hexdigest()[:16]
        res = self.promote_rule(rule_id=rule_id, verifier_passed=True, test_hash=digest)
        if res.get("ok") and isinstance(res.get("rule"), dict):
            res["rule"]["replay_verified_at"] = time.time()
            self._persist()
        return res

    def promote_rule(
        self,
        rule_id: int,
        verifier_passed: bool = False,
        test_hash: str = "",
        verify_code: Optional[str] = None,
        sandbox_timeout: int = 10,
    ) -> dict[str, Any]:
        """Promote a quarantined knowledge rule ONLY after code using it passes an executable test."""
        computed_hash = ""
        if verify_code is not None and verify_code.strip():
            sb_res = run_python_sandbox(verify_code, timeout_seconds=max(1, int(sandbox_timeout)))
            if not sb_res.success:
                detail = (sb_res.traceback_text or sb_res.stderr or "verification failed").strip()[:300]
                return {"ok": False, "error": f"Sandbox verification failed (exit {sb_res.exit_code}): {detail}"}
            verifier_passed = True
            computed_hash = hashlib.sha256(verify_code.encode("utf-8")).hexdigest()[:16]

        if not verifier_passed:
            return {"ok": False, "error": "Cannot promote quarantined knowledge without passing test verification."}
        self._ensure_loaded()
        for rule in self._data["rules"]:
            if int(rule.get("id", 0)) == int(rule_id):
                rule["status"] = "promoted"
                rule["verified_test_hash"] = (
                    test_hash or computed_hash or hashlib.sha256(str(rule_id).encode("utf-8")).hexdigest()[:16]
                )
                rule["promoted_at"] = time.time()
                self._persist()
                return {"ok": True, "rule": rule}
        return {"ok": False, "error": f"Rule #{rule_id} not found."}

    def recall_rules(
        self,
        query: str,
        top_k: int = 3,
        include_quarantined: bool = False,
    ) -> list[dict[str, Any]]:
        self._ensure_loaded()
        rules = self._data["rules"]
        if not rules:
            return []
        tokens = set(re.findall(r"[a-z0-9_]{2,}", query.lower()))
        scored: list[tuple[int, int, dict[str, Any]]] = []
        for rule in rules:
            if not include_quarantined and rule.get("status", "promoted") == "quarantined":
                continue
            haystack = f"{rule.get('task_domain', '')} {rule.get('error_signature', '')} {rule.get('winning_strategy', '')}".lower()
            r_tokens = set(re.findall(r"[a-z0-9_]{2,}", haystack))
            overlap = len(tokens & r_tokens)
            if overlap > 0:
                scored.append((overlap, int(rule.get("id", 0)), rule))
        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in scored[:top_k]]

    def list_quarantined(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        return [r for r in reversed(self._data["rules"]) if r.get("status") == "quarantined"]

    def quarantine_stats(self) -> dict[str, int]:
        self._ensure_loaded()
        q_count = sum(1 for r in self._data["rules"] if r.get("status") == "quarantined")
        p_count = sum(1 for r in self._data["rules"] if r.get("status", "promoted") == "promoted")
        return {"quarantined": q_count, "promoted": p_count}

    def list_all(self) -> dict[str, Any]:
        self._ensure_loaded()
        stats = self.quarantine_stats()
        return {
            "documents_count": len(self._data["documents"]),
            "rules_count": len(self._data["rules"]),
            "quarantined_rules_count": stats["quarantined"],
            "promoted_rules_count": stats["promoted"],
            "documents": list(reversed(self._data["documents"]))[:50],
            "rules": list(reversed(self._data["rules"]))[:50],
            "load_warning": self.last_load_error,
        }


class LearningEngine:
    """Continuous learning: semantic web cache, rule distillation, and dynamic tool synthesis."""

    def __init__(
        self,
        knowledge_path: str = "data/knowledge_store.json",
        tools_dir: str = "tools/learned",
        mutation_engine: Optional[MutationEngine] = None,
    ) -> None:
        self.knowledge = KnowledgeStore(knowledge_path)
        self.mutation_engine = mutation_engine or MutationEngine()
        self.tools_dir = tools_dir.strip("/")
        self.abs_tools_dir = os.path.join(self.mutation_engine.base_dir, self.tools_dir)
        self.registry_path = os.path.join(self.abs_tools_dir, "registry.json")

    def _load_registry(self) -> list[dict[str, Any]]:
        if not os.path.exists(self.registry_path):
            return []
        try:
            with open(self.registry_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_registry(self, items: list[dict[str, Any]]) -> None:
        os.makedirs(self.abs_tools_dir, exist_ok=True)
        self.mutation_engine._atomic_write_text(self.registry_path, json.dumps(items, indent=2))

    def list_learned_tools(self) -> list[dict[str, Any]]:
        return self._load_registry()

    def build_tool_prompt_block(self) -> str:
        tools = self.list_learned_tools()
        if not tools:
            return "None registered yet."
        lines = []
        for tool in tools[:15]:
            mod_import = f"tools.learned.{tool['name']}"
            lines.append(f"- {tool['name']} (import {mod_import} | {tool['file_path']}): {tool['description']}")
        return "\n".join(lines)

    def promote_tool(
        self,
        tool_name: str,
        description: str,
        code: str,
        critic_approved: bool = False,
    ) -> dict[str, Any]:
        if not critic_approved:
            return {"ok": False, "error": "Critic approval required before promoting learned tool."}

        clean_name = tool_name.strip()
        if not TOOL_NAME_PATTERN.match(clean_name):
            return {
                "ok": False,
                "error": "Invalid tool_name. Use 2-49 alphanumeric/underscore characters starting with a letter or underscore.",
            }
        rel_path = f"{self.tools_dir.rstrip('/')}/{clean_name}.py".replace("\\", "/")
        staged = self.mutation_engine.stage_and_verify(rel_path, code)
        if not staged.get("passed"):
            return {"ok": False, "error": str(staged.get("report", "Tool verification failed."))}

        mut_id = str(staged["mutation_id"])
        approval = self.mutation_engine.record_critic_approval(mut_id, expected_code_sha256=staged.get("code_sha256"))
        if not approval.get("ok"):
            return {"ok": False, "error": str(approval.get("error", "Critic approval binding failed."))}

        if not self.mutation_engine.is_live_mutations_enabled():
            return {
                "ok": True,
                "staged_only": True,
                "mutation_id": mut_id,
                "tool": None,
                "message": f"Tool '{clean_name}' staged and critic-approved ({mut_id}); ALLOW_LIVE_MUTATIONS=false prevented live apply.",
            }

        applied = self.mutation_engine.apply_mutation(
            mut_id,
            critic_approved=True,
            expected_code_sha256=staged.get("code_sha256"),
        )
        if not applied.get("ok"):
            return {"ok": False, "error": str(applied.get("error", "Tool registration failed."))}

        init_path = os.path.join(self.abs_tools_dir, "__init__.py")
        if not os.path.exists(init_path):
            self.mutation_engine._atomic_write_text(init_path, "# Synthesized learned tools package\n")

        file_sha256 = hashlib.sha256(code.encode("utf-8")).hexdigest()
        registry = self._load_registry()
        entry = {
            "name": clean_name,
            "description": description.strip()[:300] or f"Learned Python utility {clean_name}",
            "file_path": rel_path,
            "file_sha256": file_sha256,
            "created_at": time.time(),
        }
        registry = [r for r in registry if r.get("name") != clean_name]
        registry.append(entry)
        self._save_registry(registry)

        self.knowledge.record_rule(
            task_domain="tool_synthesis",
            error_signature="learned_tool",
            winning_strategy=f"Promoted reusable tool '{clean_name}' at {rel_path}: {entry['description']}",
            verified_test_hash=file_sha256[:16],
        )
        return {"ok": True, "staged_only": False, "tool": entry, "mutation_id": mut_id}

    def verify_learned_tools_integrity(self) -> dict[str, Any]:
        """Verify every registered learned tool exists on disk and matches its recorded SHA-256."""
        registry = self._load_registry()
        valid: list[dict[str, Any]] = []
        invalid: list[dict[str, Any]] = []
        for entry in registry:
            if not isinstance(entry, dict) or not entry.get("name"):
                invalid.append({"name": "<unknown>", "reason": "Malformed registry entry"})
                continue
            name = str(entry["name"]).strip()
            rel_path = str(entry.get("file_path") or f"{self.tools_dir.rstrip('/')}/{name}.py")
            candidate_abs = os.path.realpath(os.path.join(self.mutation_engine.base_dir, rel_path))
            base_real = os.path.realpath(self.mutation_engine.base_dir)
            try:
                common = os.path.commonpath([base_real, candidate_abs])
            except ValueError:
                common = ""
            if common != base_real or not os.path.isfile(candidate_abs):
                fallback_abs = os.path.join(self.abs_tools_dir, f"{name}.py")
                if os.path.isfile(fallback_abs):
                    candidate_abs = fallback_abs
                else:
                    invalid.append({"name": name, "reason": f"Missing file '{rel_path}'"})
                    continue

            expected_sha = str(entry.get("file_sha256") or "").strip()
            try:
                with open(candidate_abs, "r", encoding="utf-8") as handle:
                    actual_sha = hashlib.sha256(handle.read().encode("utf-8")).hexdigest()
            except OSError as exc:
                invalid.append({"name": name, "reason": f"Unreadable file: {exc}"})
                continue

            if expected_sha and actual_sha != expected_sha:
                invalid.append({
                    "name": name,
                    "reason": f"SHA-256 mismatch (expected {expected_sha[:12]}..., got {actual_sha[:12]}...)",
                })
                continue

            valid.append({"name": name, "file_path": rel_path, "file_sha256": actual_sha})

        return {"ok": len(invalid) == 0, "valid": valid, "invalid": invalid}

    async def promote_tool_async(
        self,
        tool_name: str,
        description: str,
        code: str,
        critic_approved: bool = False,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self.promote_tool,
            tool_name,
            description,
            code,
            critic_approved,
        )

    @staticmethod
    def infer_domain(task: str) -> str:
        lower = task.lower()
        if any(k in lower for k in ("http", "scrape", "web", "url", "search", "api")):
            return "web_intelligence"
        if any(k in lower for k in ("mutat", "diff", "refactor", "file", "module")):
            return "self_mutation"
        if any(k in lower for k in ("regex", "parse", "json", "csv", "text")):
            return "data_parsing"
        return "algorithm_engineering"
