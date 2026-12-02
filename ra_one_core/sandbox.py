import asyncio
import json
import os
import shutil
import signal
import sys
import tempfile
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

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


def _collect_learned_tool_sources(learned_tools_dir: Optional[str]) -> dict[str, str]:
    sources: dict[str, str] = {}
    if not learned_tools_dir or not os.path.isdir(learned_tools_dir):
        return sources
    for fname in os.listdir(learned_tools_dir):
        if fname.endswith(".py") and fname != "__init__.py":
            src = os.path.join(learned_tools_dir, fname)
            if os.path.isfile(src):
                with open(src, "r", encoding="utf-8", errors="replace") as handle:
                    sources[fname] = handle.read()
    return sources


def _populate_work_dir(
    work_dir: str,
    code: str,
    learned_tools_dir: Optional[str] = None,
    learned_tool_sources: Optional[dict[str, str]] = None,
    runner_work_dir: Optional[str] = None,
) -> str:
    user_script = os.path.join(work_dir, "sandbox_task.py")
    runner_script = os.path.join(work_dir, "_raone_runner.py")
    effective_root = runner_work_dir or work_dir
    effective_script = os.path.join(effective_root, "sandbox_task.py")

    sources = learned_tool_sources if learned_tool_sources is not None else _collect_learned_tool_sources(learned_tools_dir)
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
            try:
                cur_soft, cur_hard = resource.getrlimit(res_key)
                if cur_hard != resource.RLIM_INFINITY:
                    hard = min(hard, cur_hard)
                soft = min(soft, hard)
                resource.setrlimit(res_key, (soft, hard))
            except Exception:
                pass

    return _apply_limits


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
            try:
                if use_process_group_kill and os.name == "posix":
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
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
    ) -> SandboxResult:
        with tempfile.TemporaryDirectory(prefix="raone_sb_") as work_dir:
            runner_script = _populate_work_dir(
                work_dir,
                code,
                learned_tools_dir=learned_tools_dir,
                learned_tool_sources=learned_tool_sources,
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
                "--tmpfs", "/tmp",
                "--bind", work_dir, "/sandbox",
                "--chdir", "/sandbox",
                "--clearenv",
                "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                "--setenv", "HOME", "/sandbox",
                "--setenv", "TMPDIR", "/tmp",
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
                )
                stdout, stderr, rc, timed_out = await _run_bounded_subprocess(
                    proc,
                    timeout_seconds=float(max(1, timeout_seconds) + 2),
                    use_process_group_kill=False,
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

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        with tempfile.TemporaryDirectory(prefix="raone_dkr_") as work_dir:
            _populate_work_dir(work_dir, code, learned_tools_dir=learned_tools_dir, runner_work_dir="/sandbox")
            os.chmod(work_dir, 0o755)
            mem_mb = max(128, int(os.getenv("SANDBOX_MEMORY_MB", str(DEFAULT_SANDBOX_MEMORY_MB))))

            cmd = [
                "docker",
                "run",
                "--rm",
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
                "/tmp",
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                "-e",
                "PYTHONUNBUFFERED=1",
                self.image,
                "python3",
                "-I",
                "/sandbox/_raone_runner.py",
            ]

            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={"PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin")},
                )
                stdout, stderr, rc, timed_out = await _run_bounded_subprocess(
                    proc,
                    timeout_seconds=float(max(1, timeout_seconds) + 5),
                    use_process_group_kill=False,
                )
                if timed_out:
                    msg = "ExecutionError: Docker sandbox exceeded timeout limit."
                    return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except Exception as exc:
                msg = f"DockerSandboxCrash: {str(exc)}"
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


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
    ) -> SandboxResult:
        if not self.endpoint_url:
            msg = "RemoteSandboxError: RA_ONE_SANDBOX_URL is not configured."
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)

        payload = {
            "code": code,
            "timeout_seconds": max(1, int(timeout_seconds)),
            "learned_tools": _collect_learned_tool_sources(learned_tools_dir),
        }
        raw_body = json.dumps(payload).encode("utf-8")

        def _post_sync() -> dict[str, object]:
            headers = {"Content-Type": "application/json"}
            if self.shared_secret:
                headers["X-Sandbox-Token"] = self.shared_secret
            req = urllib.request.Request(self.endpoint_url, data=raw_body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=float(max(1, timeout_seconds) + 5)) as resp:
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
            msg = f"RemoteSandboxError: {str(exc)}"
            return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


def _discover_default_learned_tools_dir() -> Optional[str]:
    for candidate in ("tools/learned", "ra_one_core/tools/learned"):
        abs_cand = os.path.abspath(candidate)
        if os.path.isdir(abs_cand):
            return abs_cand
    return None


def select_sandbox_backend() -> SandboxBackend:
    mode = os.getenv("RA_ONE_SANDBOX_BACKEND", "auto").strip().lower()
    if mode == "remote" or (mode == "auto" and os.getenv("RA_ONE_SANDBOX_URL", "").strip()):
        return RemoteSandboxBackend()
    if mode == "bubblewrap":
        return BubblewrapSandboxBackend()
    if mode == "docker":
        return DockerSandboxBackend()
    if mode == "auto" and shutil.which("docker") and os.path.exists("/var/run/docker.sock"):
        return DockerSandboxBackend()
    return SubprocessSandboxBackend()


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
