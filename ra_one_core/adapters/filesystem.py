import asyncio
import os
import posixpath
import re
from typing import Any

from mutation_engine import IMMUTABLE_BASENAMES, IMMUTABLE_KERNEL_FILES, _is_in_immutable_package

from .base import HardwareAdapter


class WorkdirFilesystemAdapter(HardwareAdapter):
    """Confined filesystem adapter enforcing realpath workdir containment and kernel/secret protections."""

    name = "filesystem"

    def __init__(
        self,
        workdir: str = ".",
        max_read_bytes: int = 65536,
        max_write_bytes: int = 1_048_576,
    ) -> None:
        self.workdir = os.path.realpath(os.path.abspath(workdir))
        self.max_read_bytes = max(1, int(max_read_bytes))
        self.max_write_bytes = max(1, int(max_write_bytes))
        self.writes_disabled = False

    def resolve_path(self, rel_path: str, write_mode: bool = False) -> tuple[bool, str, str]:
        raw = (rel_path or "").strip()
        if not raw or "\x00" in raw:
            return False, "", "Empty or malformed path."

        slashed = raw.replace("\\", "/")
        if slashed.startswith("/") or re.match(r"^[A-Za-z]:", slashed):
            return False, "", f"Absolute path '{raw}' denied."

        trimmed = re.sub(r"^(?:\./)+", "", slashed)
        parts = [p for p in trimmed.split("/") if p]
        if any(p == ".." for p in parts):
            return False, "", f"Path traversal denied: {raw}"

        normed = posixpath.normpath(trimmed)
        if normed in ("", ".", "..") or normed.startswith("../") or normed.startswith("/"):
            return False, "", f"Path escapes workdir: {raw}"

        target_real = os.path.realpath(os.path.join(self.workdir, normed))
        try:
            common = os.path.commonpath([self.workdir, target_real])
        except ValueError:
            return False, "", f"Path escapes workdir: {raw}"
        if common != self.workdir or target_real == self.workdir:
            return False, "", f"Path escapes workdir: {raw}"

        resolved_rel = os.path.relpath(target_real, self.workdir).replace("\\", "/").lower()
        base_name = posixpath.basename(resolved_rel)
        rel_parts = resolved_rel.split("/")
        if (
            resolved_rel in IMMUTABLE_KERNEL_FILES
            or base_name in IMMUTABLE_BASENAMES
            or _is_in_immutable_package(resolved_rel)
            or base_name.startswith(".env")
            or ".git" in rel_parts
            or ".raone_snapshots" in rel_parts
            or "data" in rel_parts
            or resolved_rel.endswith((".db", ".sqlite", ".sqlite3", ".key", ".pem", ".p12", ".pfx"))
        ):
            return False, "", f"Policy blocked access to protected path '{normed}'."

        if write_mode and resolved_rel.startswith("server/"):
            return False, "", f"Policy blocked write to '{normed}'."

        return True, target_real, ""

    def read_text(self, rel_path: str) -> tuple[bool, str, str]:
        ok, abs_path, err = self.resolve_path(rel_path, write_mode=False)
        if not ok:
            return False, "", err
        if not os.path.isfile(abs_path):
            return False, "", f"FileNotFoundError: {rel_path}"
        with open(abs_path, "rb") as handle:
            raw = handle.read(self.max_read_bytes)
        if b"\x00" in raw:
            return False, "", f"BinaryFileError: {rel_path} is binary."
        return True, raw.decode("utf-8", errors="replace"), ""

    async def read_text_async(self, rel_path: str) -> tuple[bool, str, str]:
        return await asyncio.to_thread(self.read_text, rel_path)

    def write_text(self, rel_path: str, content: str) -> tuple[bool, str, str]:
        if self.writes_disabled:
            return False, "", "FilesystemAdapter is in fail-safe emergency stop state."
        encoded_len = len(content.encode("utf-8", errors="replace"))
        if encoded_len > self.max_write_bytes:
            return False, "", f"Write exceeds {self.max_write_bytes} byte limit ({encoded_len} bytes)."
        ok, abs_path, err = self.resolve_path(rel_path, write_mode=True)
        if not ok:
            return False, "", err
        os.makedirs(os.path.dirname(abs_path), exist_ok=True)
        with open(abs_path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return True, f"Wrote {len(content)} bytes to {rel_path}", ""

    async def write_text_async(self, rel_path: str, content: str) -> tuple[bool, str, str]:
        return await asyncio.to_thread(self.write_text, rel_path, content)

    def emergency_stop(self) -> dict[str, Any]:
        self.writes_disabled = True
        return {"cutoff": True, "adapter": self.name, "writes_disabled": True}
