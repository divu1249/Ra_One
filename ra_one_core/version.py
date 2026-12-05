import os
import re
from pathlib import Path

_CORE_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CORE_DIR.parent
_VERSION_FILE = _REPO_ROOT / "VERSION"
_CHANGELOG_FILE = _REPO_ROOT / "CHANGELOG.md"


def get_version() -> str:
    """Return authoritative semantic version read from repository root /VERSION."""
    if _VERSION_FILE.is_file():
        raw = _VERSION_FILE.read_text(encoding="utf-8").strip()
        if raw:
            return raw
    env_fallback = os.getenv("RA_ONE_VERSION", "").strip()
    return env_fallback or "5.0"


def read_changelog_top_version(changelog_path: str | Path | None = None) -> str:
    """Extract the newest release version heading from CHANGELOG.md."""
    target = Path(changelog_path) if changelog_path is not None else _CHANGELOG_FILE
    if not target.is_file():
        return ""
    for line in target.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^##\s+\[?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\]?", line.strip())
        if match:
            return match.group(1)
    return ""


__version__ = get_version()
