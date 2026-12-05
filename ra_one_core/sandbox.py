import ast
import asyncio
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional

try:
    import resource  # POSIX resource limits
except ImportError:
    resource = None  # type: ignore[assignment]


MAX_SANDBOX_OUTPUT_CHARS = 32_768
MAX_SANDBOX_CAPTURE_BYTES = MAX_SANDBOX_OUTPUT_CHARS * 4
DEFAULT_SANDBOX_MEMORY_MB = 512
DEFAULT_SANDBOX_MAX_PROCS = 32
DEFAULT_SANDBOX_FILE_MB = 10


@dataclass
class SandboxResult:
    success: bool
    stdout: str
    stderr: str
    exit_code: int
    traceback_text: str


def build_clean_sandbox_env(work_dir: str) -> dict[str, str]:
    """Build minimal environment stripping all API keys, tokens, and host secrets."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": work_dir,
        "TMPDIR": work_dir,
        "TMP": work_dir,
        "TEMP": work_dir,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _truncate_output(text: str, limit: int = MAX_SANDBOX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def _load_authorized_learned_tool_names(learned_tools_dir: Optional[str]) -> Optional[set[str]]:
    if not learned_tools_dir:
        return None
    reg_path = os.path.join(learned_tools_dir, "registry.json")
    if not os.path.isfile(reg_path):
        return None
    try:
        with open(reg_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, list):
            return set()
        authorized: set[str] = set()
        for item in data:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            fname = f"{str(item['name']).strip()}.py"
            expected_sha = str(item.get("file_sha256") or "").strip()
            if expected_sha:
                tool_path = os.path.join(learned_tools_dir, fname)
                if not os.path.isfile(tool_path):
                    continue
                with open(tool_path, "r", encoding="utf-8") as tf:
                    actual_sha = hashlib.sha256(tf.read().encode("utf-8")).hexdigest()
                if actual_sha != expected_sha:
                    continue
            authorized.add(fname)
        return authorized
    except Exception:
        return set()


def _extract_requested_learned_tools(code: str) -> tuple[bool, set[str]]:
    """Inspect Python AST to determine which tools.learned.* modules are explicitly requested."""
    requested: set[str] = set()
    include_all_authorized = False
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False, requested

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name or ""
                if name == "tools.learned" or name == "tools":
                    include_all_authorized = True
                elif name.startswith("tools.learned."):
                    mod = name[len("tools.learned.") :].split(".", 1)[0]
                    if mod:
                        requested.add(f"{mod}.py")
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            if mod_name == "tools.learned":
                for alias in node.names:
                    if alias.name == "*":
                        include_all_authorized = True
                    else:
                        requested.add(f"{alias.name}.py")
            elif mod_name.startswith("tools.learned."):
                mod = mod_name[len("tools.learned.") :].split(".", 1)[0]
                if mod:
                    requested.add(f"{mod}.py")
    return include_all_authorized, requested


def _collect_learned_tool_sources(
    learned_tools_dir: Optional[str],
    code: Optional[str] = None,
    requested_tools: Optional[set[str]] = None,
) -> dict[str, str]:
    sources: dict[str, str] = {}
    if not learned_tools_dir or not os.path.isdir(learned_tools_dir):
        return sources

    authorized = _load_authorized_learned_tool_names(learned_tools_dir)
    include_all = code is None and requested_tools is None
    want_names: set[str] = set()
    if requested_tools is not None:
        want_names |= {f"{n}.py" if not n.endswith(".py") else n for n in requested_tools}
    if code is not None:
        want_all, ast_mods = _extract_requested_learned_tools(code)
        include_all = include_all or want_all
        want_names |= ast_mods

    if not include_all and not want_names:
        return sources

    for fname in sorted(os.listdir(learned_tools_dir)):
        if not (fname.endswith(".py") and fname != "__init__.py"):
            continue
        if authorized is not None and fname not in authorized:
            continue
        if not include_all and fname not in want_names:
            continue
        src = os.path.join(learned_tools_dir, fname)
        if os.path.isfile(src):
            with open(src, "r", encoding="utf-8", errors="replace") as handle:
                sources[fname] = handle.read()
    return sources


def _write_sandbox_files(work_dir: str, sandbox_files: Optional[dict[str, str]]) -> None:
    if not sandbox_files:
        return
    root_real = os.path.realpath(work_dir)
    for rel_path, content in sandbox_files.items():
        if not isinstance(rel_path, str) or not isinstance(content, str):
            continue
        norm = rel_path.replace("\\", "/").strip()
        if not norm or norm.startswith("/") or ".." in norm.split("/") or "\x00" in norm:
            continue
        dest = os.path.realpath(os.path.join(root_real, norm))
        if os.path.commonpath([root_real, dest]) != root_real or dest == root_real:
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(content)


def _populate_work_dir(
    work_dir: str,
    code: str,
    learned_tools_dir: Optional[str] = None,
    learned_tool_sources: Optional[dict[str, str]] = None,
    runner_work_dir: Optional[str] = None,
    sandbox_files: Optional[dict[str, str]] = None,
) -> str:
    user_script = os.path.join(work_dir, "sandbox_task.py")
    runner_script = os.path.join(work_dir, "_raone_runner.py")
    effective_root = runner_work_dir or work_dir
    effective_script = os.path.join(effective_root, "sandbox_task.py")

    _write_sandbox_files(work_dir, sandbox_files)

    sources = (
        learned_tool_sources
        if learned_tool_sources is not None
        else _collect_learned_tool_sources(learned_tools_dir, code=code)
    )
    if sources:
        dest_tools_dir = os.path.join(work_dir, "tools", "learned")
        os.makedirs(dest_tools_dir, exist_ok=True)
        for pkg_init in (os.path.join(work_dir, "tools", "__init__.py"), os.path.join(dest_tools_dir, "__init__.py")):
            with open(pkg_init, "w", encoding="utf-8") as f:
                f.write("")
        for fname, content in sources.items():
            safe_name = os.path.basename(fname)
            if safe_name.endswith(".py") and safe_name != "__init__.py":
                with open(os.path.join(dest_tools_dir, safe_name), "w", encoding="utf-8") as f:
                    f.write(content)

    with open(user_script, "w", encoding="utf-8") as f:
        f.write(code)

    runner_body = (
        "import runpy, sys\n"
        f"sys.path.insert(0, {effective_root!r})\n"
        f"runpy.run_path({effective_script!r}, run_name='__main__')\n"
    )
    with open(runner_script, "w", encoding="utf-8") as f:
        f.write(runner_body)

    return runner_script


def _make_posix_preexec(timeout_seconds: int):
    if os.name != "posix":
        return None

    mem_mb = max(128, int(os.getenv("SANDBOX_MEMORY_MB", str(DEFAULT_SANDBOX_MEMORY_MB))))
    enable_nproc = os.getenv("SANDBOX_ENABLE_RLIMIT_NPROC", "false").strip().lower() == "true"
    max_procs = max(8, int(os.getenv("SANDBOX_MAX_PROCS", str(DEFAULT_SANDBOX_MAX_PROCS))))
    fsize_bytes = DEFAULT_SANDBOX_FILE_MB * 1024 * 1024
    as_bytes = mem_mb * 1024 * 1024

    def _apply_limits() -> None:
        os.setsid()
        if resource is None:
            return
        limits = [
            (resource.RLIMIT_CPU, (max(1, timeout_seconds), max(1, timeout_seconds) + 1)),
            (resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes)),
            (resource.RLIMIT_AS, (as_bytes, as_bytes)),
        ]
        # RLIMIT_NPROC is per-UID on Linux; only apply when explicitly opted in (e.g. dedicated sandbox UID)
        if enable_nproc:
            limits.append((resource.RLIMIT_NPROC, (max_procs, max_procs)))

        for res_key, (soft, hard) in limits:
            with contextlib.suppress(Exception):
                _cur_soft, cur_hard = resource.getrlimit(res_key)
                if cur_hard != resource.RLIM_INFINITY:
                    hard = min(hard, cur_hard)
                soft = min(soft, hard)
                resource.setrlimit(res_key, (soft, hard))

    return _apply_limits


def _make_session_preexec():
    if os.name != "posix":
        return None

    def _new_sess() -> None:
        os.setsid()

    return _new_sess


async def _read_stream_capped(stream: Optional[asyncio.StreamReader], max_bytes: int = MAX_SANDBOX_CAPTURE_BYTES) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    captured = 0
    truncated = False
    while True:
        chunk = await stream.read(8192)
        if not chunk:
            break
        if captured < max_bytes:
            take = min(len(chunk), max_bytes - captured)
            chunks.append(chunk[:take])
            captured += take
            if take < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


async def _run_bounded_subprocess(
    proc: asyncio.subprocess.Process,
    timeout_seconds: float,
    use_process_group_kill: bool = True,
) -> tuple[str, str, int, bool]:
    try:
        async with asyncio.timeout(timeout_seconds):
            (out_b, out_trunc), (err_b, err_trunc), rc = await asyncio.gather(
                _read_stream_capped(proc.stdout),
                _read_stream_capped(proc.stderr),
                proc.wait(),
            )
        stdout = _truncate_output(out_b.decode("utf-8", errors="replace"))
        if out_trunc and "[truncated" not in stdout:
            stdout += "\n... [output stream byte-capped]"
        stderr = _truncate_output(err_b.decode("utf-8", errors="replace"))
        if err_trunc and "[truncated" not in stderr:
            stderr += "\n... [stderr stream byte-capped]"
        return stdout, stderr, int(rc if rc is not None else 1), False
    except (asyncio.TimeoutError, TimeoutError):
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                if use_process_group_kill and os.name == "posix":
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=2.0)
        return "", "", 124, True


class SandboxBackend(ABC):
    @abstractmethod
    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        raise NotImplementedError


class SubprocessSandboxBackend(SandboxBackend):
    """Non-blocking isolated Python -I subprocess sandbox with bounded stream reads & resource limits."""

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
        learned_tool_sources: Optional[dict[str, str]] = None,
        sandbox_files: Optional[dict[str, str]] = None,
    ) -> SandboxResult:
        with tempfile.TemporaryDirectory(prefix="raone_sb_") as work_dir:
            runner_script = _populate_work_dir(
                work_dir,
                code,
                learned_tools_dir=learned_tools_dir,
                learned_tool_sources=learned_tool_sources,
                sandbox_files=sandbox_files,
            )
            clean_env = build_clean_sandbox_env(work_dir)
            preexec = _make_posix_preexec(timeout_seconds)

            try:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    runner_script,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=work_dir,
                    env=clean_env,
                    preexec_fn=preexec,
                )
                stdout, stderr, rc, timed_out = await _run_bounded_subprocess(
                    proc,
                    timeout_seconds=float(max(1, timeout_seconds)),
                    use_process_group_kill=True,
                )
                if timed_out:
                    msg = "ExecutionError: Sandbox subprocess exceeded timeout limit."
                    return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except Exception as exc:
                msg = f"SandboxCrash: {str(exc)}"
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


class BubblewrapSandboxBackend(SandboxBackend):
    """Linux user/PID/network/mount namespace sandbox using bubblewrap (`bwrap`)."""

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        if not shutil.which("bwrap"):
            msg = "BubblewrapSandboxError: 'bwrap' binary not found; refusing to downgrade isolation."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)
        bwrap_bin = shutil.which("bwrap") or "bwrap"
        with tempfile.TemporaryDirectory(prefix="raone_bwrap_") as work_dir:
            _populate_work_dir(
                work_dir,
                code,
                learned_tools_dir=learned_tools_dir,
                runner_work_dir="/sandbox",
            )
            cmd = [
                bwrap_bin,
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--ro-bind", "/usr", "/usr",
                "--ro-bind", "/bin", "/bin",
                "--ro-bind", "/lib", "/lib",
                "--proc", "/proc",
                "--dev", "/dev",
                "--tmpfs", "/tmp",  # noqa: S108  # nosec B108 - isolated container tmpfs mount
                "--bind", work_dir, "/sandbox",
                "--chdir", "/sandbox",
                "--clearenv",
                "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                "--setenv", "HOME", "/sandbox",
                "--setenv", "TMPDIR", "/tmp",  # noqa: S108  # nosec B108 - isolated container tmpfs path
                "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
                "--setenv", "PYTHONUNBUFFERED", "1",
            ]
            if os.path.isdir("/lib64"):
                cmd.extend(["--ro-bind", "/lib64", "/lib64"])
            if os.path.isdir("/usr/local"):
                cmd.extend(["--ro-bind", "/usr/local", "/usr/local"])
            cmd.extend([sys.executable, "-I", "/sandbox/_raone_runner.py"])

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
                    preexec_fn=_make_session_preexec(),
                )
                stdout, stderr, rc, timed_out = await _run_bounded_subprocess(
                    proc,
                    timeout_seconds=float(max(1, timeout_seconds) + 2),
                    use_process_group_kill=True,
                )
                if timed_out:
                    msg = "ExecutionError: Bubblewrap sandbox exceeded timeout limit."
                    return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except Exception as exc:
                msg = f"BubblewrapSandboxCrash: {str(exc)}"
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


class DockerSandboxBackend(SandboxBackend):
    """Hardened ephemeral container sandbox (--network none, --read-only, dropped caps, no secrets)."""

    def __init__(self, image: Optional[str] = None) -> None:
        self.image = (image or os.getenv("RA_ONE_SANDBOX_IMAGE", "python:3.11-slim")).strip()

    async def _cleanup_container(self, container_name: str) -> None:
        if not shutil.which("docker"):
            return
        try:
            rm_proc = await asyncio.create_subprocess_exec(
                "docker",
                "rm",
                "-f",
                container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                env={"PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin")},
            )
            await asyncio.wait_for(rm_proc.wait(), timeout=5.0)
        except Exception as cleanup_exc:
            _ = cleanup_exc

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        exec_id = secrets.token_hex(6)
        container_name = f"raone_sb_{exec_id}"
        with tempfile.TemporaryDirectory(prefix="raone_dkr_") as work_dir:
            _populate_work_dir(work_dir, code, learned_tools_dir=learned_tools_dir, runner_work_dir="/sandbox")
            os.chmod(work_dir, 0o755)  # noqa: S103  # nosec B103 - read-only mount readable by UID 65534 container
            mem_mb = max(128, int(os.getenv("SANDBOX_MEMORY_MB", str(DEFAULT_SANDBOX_MEMORY_MB))))

            cmd = [
                "docker",
                "run",
                "--rm",
                "--name",
                container_name,
                "--label",
                f"raone.exec_id={exec_id}",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "--memory",
                f"{mem_mb}m",
                "--pids-limit",
                str(DEFAULT_SANDBOX_MAX_PROCS),
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "65534:65534",
                "-v",
                f"{work_dir}:/sandbox:ro",
                "-w",
                "/tmp",  # noqa: S108  # nosec B108 - ephemeral read-only container tmpfs workdir
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                "-e",
                "PYTHONUNBUFFERED=1",
                self.image,
                "python3",
                "-I",
                "/sandbox/_raone_runner.py",
            ]

            timed_out = False
            failed_or_aborted = False
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={"PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin")},
                    preexec_fn=_make_session_preexec(),
                )
                stdout, stderr, rc, timed_out = await _run_bounded_subprocess(
                    proc,
                    timeout_seconds=float(max(1, timeout_seconds) + 5),
                    use_process_group_kill=True,
                )
                if timed_out:
                    failed_or_aborted = True
                    msg = "ExecutionError: Docker sandbox exceeded timeout limit."
                    return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except BaseException as exc:
                failed_or_aborted = True
                if isinstance(exc, asyncio.CancelledError):
                    raise
                msg = f"DockerSandboxCrash: {str(exc)}"
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)
            finally:
                if timed_out or failed_or_aborted:
                    await self._cleanup_container(container_name)


class RemoteSandboxBackend(SandboxBackend):
    """Execute untrusted Python in a dedicated isolated sandbox_runner service (separate UID/network/no secrets)."""

    def __init__(self, endpoint_url: Optional[str] = None, shared_secret: Optional[str] = None) -> None:
        self.endpoint_url = (endpoint_url or os.getenv("RA_ONE_SANDBOX_URL", "")).strip()
        self.shared_secret = (
            shared_secret if shared_secret is not None else os.getenv("RA_ONE_SANDBOX_SECRET", "")
        ).strip()

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
        requested_tools: Optional[set[str]] = None,
        sandbox_files: Optional[dict[str, str]] = None,
    ) -> SandboxResult:
        if not self.endpoint_url:
            msg = "RemoteSandboxError: RA_ONE_SANDBOX_URL is not configured."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)
        if not self.shared_secret:
            msg = "RemoteSandboxAuthError: RA_ONE_SANDBOX_SECRET is required for authenticated remote sandbox execution."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)

        payload: dict[str, Any] = {
            "code": code,
            "timeout_seconds": max(1, int(timeout_seconds)),
            "learned_tools": _collect_learned_tool_sources(
                learned_tools_dir,
                code=code,
                requested_tools=requested_tools,
            ),
        }
        if sandbox_files:
            payload["files"] = sandbox_files
        raw_body = json.dumps(payload).encode("utf-8")

        if not self.endpoint_url.lower().startswith(("http://", "https://")):
            msg = f"RemoteSandboxError: Unsupported sandbox URL scheme '{self.endpoint_url}'."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)

        def _post_sync() -> dict[str, object]:
            headers = {
                "Content-Type": "application/json",
                "X-Sandbox-Token": self.shared_secret,
            }
            req = urllib.request.Request(self.endpoint_url, data=raw_body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=float(max(1, timeout_seconds) + 5)) as resp:  # noqa: S310  # nosec B310 - scheme validated above
                return json.loads(resp.read().decode("utf-8"))

        try:
            data = await asyncio.to_thread(_post_sync)
            return SandboxResult(
                success=bool(data.get("success", False)),
                stdout=str(data.get("stdout", "")),
                stderr=str(data.get("stderr", "")),
                exit_code=int(data.get("exit_code", 1)),
                traceback_text=str(data.get("traceback_text", "")),
            )
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            msg = f"RemoteSandboxHTTP {exc.code}: {detail}"
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)
        except Exception as exc:
            msg = f"RemoteSandboxError: {type(exc).__name__}"
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


class UnconfiguredSandboxBackend(SandboxBackend):
    """Fail-closed backend returned when no isolated sandbox is configured and insecure fallback is disabled."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        return SandboxResult(
            success=False,
            stdout="",
            stderr=self.reason,
            exit_code=1,
            traceback_text=self.reason,
        )


def _discover_default_learned_tools_dir() -> Optional[str]:
    for candidate in ("tools/learned", "ra_one_core/tools/learned"):
        abs_cand = os.path.abspath(candidate)
        if os.path.isdir(abs_cand):
            return abs_cand
    return None


def _is_insecure_subprocess_allowed() -> bool:
    return os.getenv("RA_ONE_ALLOW_INSECURE_SUBPROCESS", "false").strip().lower() == "true"


def select_sandbox_backend() -> SandboxBackend:
    mode = os.getenv("RA_ONE_SANDBOX_BACKEND", "remote").strip().lower() or "remote"
    if mode == "remote":
        return RemoteSandboxBackend()
    if mode == "bubblewrap":
        return BubblewrapSandboxBackend()
    if mode == "docker":
        return DockerSandboxBackend()
    if mode == "subprocess":
        if _is_insecure_subprocess_allowed():
            return SubprocessSandboxBackend()
        return UnconfiguredSandboxBackend(
            "SandboxSecurityError: Subprocess sandbox requires RA_ONE_ALLOW_INSECURE_SUBPROCESS=true."
        )
    if mode == "auto":
        if os.getenv("RA_ONE_SANDBOX_URL", "").strip():
            return RemoteSandboxBackend()
        if shutil.which("bwrap"):
            return BubblewrapSandboxBackend()
        if shutil.which("docker") and os.path.exists("/var/run/docker.sock"):
            return DockerSandboxBackend()
        if _is_insecure_subprocess_allowed():
            return SubprocessSandboxBackend()
        return UnconfiguredSandboxBackend(
            "SandboxSecurityError: No isolated sandbox backend available; refusing silent downgrade to subprocess."
        )
    return UnconfiguredSandboxBackend(f"SandboxSecurityError: Unknown RA_ONE_SANDBOX_BACKEND '{mode}'.")


def get_sandbox_diagnostics() -> dict[str, Any]:
    backend = select_sandbox_backend()
    backend_name = type(backend).__name__
    isolated = isinstance(backend, (RemoteSandboxBackend, BubblewrapSandboxBackend, DockerSandboxBackend))
    ready = True
    if isinstance(backend, UnconfiguredSandboxBackend):
        ready = False
    elif isinstance(backend, RemoteSandboxBackend):
        ready = bool(backend.endpoint_url and backend.shared_secret)
    elif isinstance(backend, BubblewrapSandboxBackend):
        ready = bool(shutil.which("bwrap"))
    elif isinstance(backend, DockerSandboxBackend):
        ready = bool(shutil.which("docker") and os.path.exists("/var/run/docker.sock"))

    return {
        "ready": ready,
        "backend": backend_name,
        "mode": os.getenv("RA_ONE_SANDBOX_BACKEND", "remote").strip().lower() or "remote",
        "isolated": isolated,
        "insecure_subprocess_allowed": _is_insecure_subprocess_allowed(),
        "remote_url_configured": bool(os.getenv("RA_ONE_SANDBOX_URL", "").strip()),
        "remote_secret_configured": bool(os.getenv("RA_ONE_SANDBOX_SECRET", "").strip()),
        "python_executable": sys.executable,
        "timeout_seconds": int(os.getenv("SANDBOX_TIMEOUT_SECONDS", "10")),
    }


async def run_python_sandbox_async(
    code: str,
    timeout_seconds: int = 10,
    learned_tools_dir: Optional[str] = None,
    backend: Optional[SandboxBackend] = None,
) -> SandboxResult:
    active_backend = backend or select_sandbox_backend()
    tools_dir = learned_tools_dir if learned_tools_dir is not None else _discover_default_learned_tools_dir()
    return await active_backend.execute_python(
        code=code,
        timeout_seconds=timeout_seconds,
        learned_tools_dir=tools_dir,
    )


def run_python_sandbox(
    code: str,
    timeout_seconds: int = 10,
    learned_tools_dir: Optional[str] = None,
    backend: Optional[SandboxBackend] = None,
) -> SandboxResult:
    """Synchronous convenience wrapper (only for non-async callers / legacy tests)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            run_python_sandbox_async(
                code=code,
                timeout_seconds=timeout_seconds,
                learned_tools_dir=learned_tools_dir,
                backend=backend,
            )
        )

    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(
            lambda: asyncio.run(
                run_python_sandbox_async(
                    code=code,
                    timeout_seconds=timeout_seconds,
                    learned_tools_dir=learned_tools_dir,
                    backend=backend,
                )
            )
        )
        return fut.result(timeout=float(timeout_seconds + 5))
