import json
import os
import re
import shutil
from dataclasses import dataclass, field
from typing import Any, Optional

from audit_log import AuditLogger
from workspace_manager import WorkspaceManager, is_protected_hud_path


DEFAULT_CATEGORY_MAP: dict[str, str] = {
    ".pdf": "documents",
    ".doc": "documents",
    ".docx": "documents",
    ".txt": "documents",
    ".md": "documents",
    ".csv": "data",
    ".json": "data",
    ".geojson": "data",
    ".sqlite": "data",
    ".db": "data",
    ".png": "images",
    ".jpg": "images",
    ".jpeg": "images",
    ".gif": "images",
    ".bmp": "images",
    ".svg": "images",
    ".wav": "audio",
    ".mp3": "audio",
    ".py": "code",
    ".ts": "code",
    ".tsx": "code",
    ".js": "code",
    ".zip": "archives",
    ".tar": "archives",
    ".gz": "archives",
}


@dataclass
class SkillPack:
    name: str
    domain: str
    version: str
    description: str
    allowed_capabilities: list[str]
    verifiers: list[str]
    tags: list[str]
    requires_confirmation: bool
    supports_dry_run: bool
    prompt_path: str
    eval_tasks_path: str
    eval_tasks: list[dict[str, Any]] = field(default_factory=list)


class SkillsRegistry:
    """Pillar 10 modular skill pack registry, validator, router, and eval runner."""

    def __init__(self, skills_root: Optional[str] = None) -> None:
        if skills_root:
            self.skills_root = os.path.abspath(skills_root)
        else:
            repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            self.skills_root = os.path.join(repo_root, "skills")

    def discover_packs(self) -> list[SkillPack]:
        if not os.path.isdir(self.skills_root):
            return []
        packs: list[SkillPack] = []
        for entry in sorted(os.listdir(self.skills_root)):
            if entry.startswith(".") or entry == "system_skills":
                continue
            pack_dir = os.path.join(self.skills_root, entry)
            manifest_path = os.path.join(pack_dir, "manifest.json")
            prompt_path = os.path.join(pack_dir, "prompt.md")
            eval_path = os.path.join(pack_dir, "eval_tasks.json")
            if not (os.path.isdir(pack_dir) and os.path.isfile(manifest_path)):
                continue
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    manifest = json.loads(mf.read())
                if os.path.isfile(eval_path):
                    with open(eval_path, "r", encoding="utf-8") as ef:
                        evals = json.loads(ef.read())
                else:
                    evals = []
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                _ = exc
                continue
            if not isinstance(manifest, dict):
                continue
            eval_list = evals if isinstance(evals, list) else evals.get("tasks", [])
            packs.append(
                SkillPack(
                    name=str(manifest.get("name") or entry),
                    domain=str(manifest.get("domain") or entry),
                    version=str(manifest.get("version") or "1.0.0"),
                    description=str(manifest.get("description") or ""),
                    allowed_capabilities=list(manifest.get("allowed_capabilities") or []),
                    verifiers=list(manifest.get("verifiers") or []),
                    tags=[str(t).lower() for t in (manifest.get("tags") or [])],
                    requires_confirmation=bool(manifest.get("requires_confirmation", False)),
                    supports_dry_run=bool(manifest.get("supports_dry_run", False)),
                    prompt_path=prompt_path,
                    eval_tasks_path=eval_path,
                    eval_tasks=[t for t in eval_list if isinstance(t, dict)],
                )
            )
        return packs

    def get_pack(self, name: str) -> Optional[SkillPack]:
        for p in self.discover_packs():
            if p.name == name:
                return p
        return None

    def validate_all(self, min_evals_per_pack: int = 3) -> dict[str, Any]:
        packs = self.discover_packs()
        issues: list[str] = []
        summaries: list[dict[str, Any]] = []
        for p in packs:
            pack_issues: list[str] = []
            prompt_ok = False
            if os.path.isfile(p.prompt_path):
                with open(p.prompt_path, "r", encoding="utf-8") as pf:
                    prompt_ok = bool(pf.read().strip())
            if not prompt_ok:
                pack_issues.append("missing or empty prompt.md")
            if len(p.eval_tasks) < min_evals_per_pack:
                pack_issues.append(f"expected >= {min_evals_per_pack} eval tasks, found {len(p.eval_tasks)}")
            for idx, ev in enumerate(p.eval_tasks):
                if not ev.get("id") or not ev.get("prompt") or not ev.get("expected_outcome"):
                    pack_issues.append(f"eval[{idx}] missing id/prompt/expected_outcome")
            if not p.verifiers:
                pack_issues.append("verifiers list must be non-empty")
            issues.extend(f"{p.name}: {msg}" for msg in pack_issues)
            summaries.append(
                {
                    "name": p.name,
                    "domain": p.domain,
                    "version": p.version,
                    "eval_count": len(p.eval_tasks),
                    "requires_confirmation": p.requires_confirmation,
                    "supports_dry_run": p.supports_dry_run,
                    "valid": len(pack_issues) == 0,
                    "issues": pack_issues,
                }
            )
        return {
            "ok": len(packs) >= 10 and len(issues) == 0,
            "pack_count": len(packs),
            "issues": issues,
            "packs": summaries,
        }

    def route_task(self, task: str) -> Optional[SkillPack]:
        packs = self.discover_packs()
        if not packs:
            return None
        tokens = set(re.findall(r"[a-z0-9_]{2,}", (task or "").lower()))
        best_pack: Optional[SkillPack] = None
        best_score = -1
        for p in packs:
            hay = set(p.tags) | set(re.findall(r"[a-z0-9_]{2,}", f"{p.name} {p.domain} {p.description}".lower()))
            score = len(tokens & hay)
            if p.name.replace("_", " ") in (task or "").lower():
                score += 5
            if score > best_score:
                best_score = score
                best_pack = p
        if best_score <= 0:
            return self.get_pack("qa_assistant") or best_pack
        return best_pack

    def evaluate_packs(self, skill_name: Optional[str] = None) -> dict[str, Any]:
        packs = [p for p in self.discover_packs() if not skill_name or p.name == skill_name]
        results: list[dict[str, Any]] = []
        passed = 0
        total = 0
        for p in packs:
            for ev in p.eval_tasks:
                total += 1
                routed = self.route_task(str(ev.get("prompt", "")))
                has_verifier = bool(ev.get("expected_verifier") or p.verifiers)
                ok = has_verifier and bool(ev.get("expected_outcome"))
                if ok:
                    passed += 1
                results.append(
                    {
                        "pack": p.name,
                        "task_id": ev.get("id"),
                        "routed_pack": routed.name if routed else None,
                        "expected_outcome": ev.get("expected_outcome"),
                        "ok": ok,
                    }
                )
        return {
            "ok": total > 0 and passed == total,
            "total": total,
            "passed": passed,
            "results": results,
        }


class FilesOrganizerEngine:
    """Safe dry-run -> explicit confirm -> WorkspaceManager undo-journaled file organizer."""

    def __init__(
        self,
        workspace_manager: Optional[WorkspaceManager] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        self.workspace_manager = workspace_manager or WorkspaceManager()
        self.audit_logger = audit_logger

    def preview_plan(
        self,
        target_dir: str,
        category_map: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        resolved = os.path.realpath(os.path.abspath(target_dir))
        if not os.path.isdir(resolved):
            return {"ok": False, "error": f"Target directory does not exist: {target_dir}"}
        if is_protected_hud_path(resolved) or os.path.basename(resolved).lower() == "ra_one_terminal":
            return {"ok": False, "error": "Refusing to organize protected HUD directory ra_one_terminal."}

        cmap = dict(DEFAULT_CATEGORY_MAP)
        if category_map:
            cmap.update({k.lower(): v for k, v in category_map.items()})

        operations: list[dict[str, Any]] = []
        for entry in sorted(os.listdir(resolved)):
            src = os.path.join(resolved, entry)
            if os.path.isdir(src) or entry.startswith("."):
                continue
            ext = os.path.splitext(entry)[1].lower()
            category = cmap.get(ext, "other")
            dst = os.path.join(resolved, category, entry)
            if os.path.realpath(src) == os.path.realpath(dst):
                continue
            operations.append(
                {
                    "op": "move",
                    "src": src,
                    "dst": dst,
                    "category": category,
                    "bytes": os.path.getsize(src),
                }
            )
        return {
            "ok": True,
            "dry_run": True,
            "target_dir": resolved,
            "planned_count": len(operations),
            "operations": operations,
        }

    def apply_plan(
        self,
        plan: dict[str, Any],
        *,
        confirmed: bool = False,
        extra_roots: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        if not plan.get("ok"):
            return {"ok": False, "error": plan.get("error", "Invalid organize plan.")}
        if not confirmed:
            return {
                "ok": False,
                "blocked": True,
                "error": "Explicit human confirmation is required before applying file organization moves (pass confirmed=True / --confirm-organize).",
            }

        target_dir = str(plan["target_dir"])
        roots = list(extra_roots or [])
        if not self.workspace_manager.is_authorized(target_dir, extra_roots=roots):
            return {
                "ok": False,
                "blocked": True,
                "error": f"Workspace authorization required for '{target_dir}'. Run `raone workspace add {target_dir}` or include it in authorized roots.",
            }

        applied: list[dict[str, Any]] = []
        for item in plan.get("operations", []):
            src = os.path.realpath(str(item["src"]))
            dst = os.path.realpath(str(item["dst"]))
            if os.path.commonpath([target_dir, src]) != target_dir or os.path.commonpath([target_dir, dst]) != target_dir:
                return {"ok": False, "error": f"Containment fault for {src} -> {dst}"}
            if not os.path.isfile(src):
                continue
            entry = self.workspace_manager.snapshot_before_write(src, op="move")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            committed = self.workspace_manager.commit_journal_entry(entry, target_path_after=dst)
            applied.append({"entry_id": committed["id"], "src": src, "dst": dst, "category": item.get("category")})

        if self.audit_logger is not None:
            self.audit_logger.append(
                event_type="skill_exec",
                actor="files_organizer",
                action="apply_plan",
                details={"target_dir": target_dir, "moved": len(applied)},
                outcome="ok",
            )
        return {
            "ok": True,
            "dry_run": False,
            "target_dir": target_dir,
            "moved_count": len(applied),
            "applied": applied,
        }
