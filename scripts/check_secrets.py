import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Iterable


SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9_-]{16,}")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}")),
    ("tavily_key", re.compile(r"\btvly-[A-Za-z0-9_-]{16,}")),
    ("openrouter_key", re.compile(r"\bsk-or-(?:v\d+-)?[A-Za-z0-9_-]{16,}")),
    ("openai_or_sk_key", re.compile(r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{18,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "__pycache__",
    ".venv",
    "venv",
    ".raone_snapshots",
    ".raone_releases",
    ".raone_candidates",
    "data",
}

SCAN_EXTS = {
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".json",
    ".toml",
    ".yml",
    ".yaml",
    ".sh",
    ".env",
    ".cfg",
    ".ini",
}

FORBIDDEN_TRACKED_ENV_NAMES = {".env", ".env.local", ".env.prod", ".env.production", ".env.staging"}


def _is_test_or_fixture_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = norm.split("/")
    return (
        "tests" in parts
        or norm.endswith(".test.ts")
        or norm.endswith(".test.mjs")
        or norm.endswith(".test.js")
        or norm == ".env.example"
    )


def _git_ls_files(repo_root: Path) -> list[str] | None:
    if not (repo_root / ".git").exists() or not shutil.which("git"):
        return None
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _iter_workspace_files(repo_root: Path) -> Iterable[str]:
    for cur, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            full = Path(cur) / fname
            if full.is_symlink():
                continue
            rel = full.relative_to(repo_root).as_posix()
            ext = full.suffix.lower()
            if ext in SCAN_EXTS or fname.startswith(".env"):
                yield rel


def scan_repository(repo_root: str | Path) -> dict[str, object]:
    root = Path(repo_root).resolve()
    tracked = _git_ls_files(root)
    violations: list[dict[str, object]] = []

    if tracked is not None:
        for rel in tracked:
            base = Path(rel).name
            if base in FORBIDDEN_TRACKED_ENV_NAMES or (base.startswith(".env.") and base != ".env.example"):
                violations.append(
                    {
                        "type": "tracked_env_file",
                        "file": rel,
                        "line": 0,
                        "rule": "git_tracked_env",
                    }
                )
        candidate_files = tracked
    else:
        candidate_files = list(_iter_workspace_files(root))

    for rel in candidate_files:
        base = Path(rel).name
        if base in FORBIDDEN_TRACKED_ENV_NAMES and tracked is None:
            violations.append(
                {
                    "type": "present_env_file",
                    "file": rel,
                    "line": 0,
                    "rule": "workspace_env_file",
                }
            )
            continue

        if _is_test_or_fixture_path(rel):
            continue

        full = root / rel
        if not full.is_file() or full.is_symlink():
            continue
        ext = full.suffix.lower()
        if ext not in SCAN_EXTS and not base.startswith(".env"):
            continue
        try:
            if full.stat().st_size > 1_000_000:
                continue
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            _ = exc
            continue

        for lineno, line in enumerate(lines, start=1):
            if "secret-scan: ignore" in line:
                continue
            for rule_name, pat in SECRET_PATTERNS:
                if pat.search(line):
                    violations.append(
                        {
                            "type": "secret_pattern",
                            "file": rel,
                            "line": lineno,
                            "rule": rule_name,
                        }
                    )
                    break

    mode = "git ls-files" if tracked is not None else "workspace walk (no .git mounted)"
    return {
        "ok": len(violations) == 0,
        "git_repo_checked": tracked is not None,
        "scan_mode": mode,
        "files_checked": len(candidate_files),
        "violation_count": len(violations),
        "violations": violations,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check repo for tracked .env files or leaked secret literals")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args(argv)
    res = scan_repository(args.repo_root)
    mode = str(res["scan_mode"])
    if res["ok"]:
        print(f"OK: 0 violations across {res['files_checked']} files ({mode}).")
        return 0
    print(f"FAIL ({mode}): {res['violation_count']} secret/env violation(s) detected:")
    for item in res["violations"]:  # type: ignore[index]
        print(f" - [{item['rule']}] {item['file']}:{item['line']}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
