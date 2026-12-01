import asyncio
import os
import shutil
import signal
import sys
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

try:
    import resource  # POSIX resource limits
except ImportError:
    resource = None  # type: ignore[assignment]


MAX_SANDBOX_OUTPUT_CHARS = 32_768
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


def _populate_work_dir(work_dir: str, code: str, learned_tools_dir: Optional[str]) -> str:
    user_script = os.path.join(work_dir, "sandbox_task.py")
    runner_script = os.path.join(work_dir, "_raone_runner.py")

    if learned_tools_dir and os.path.isdir(learned_tools_dir):
        dest_tools_dir = os.path.join(work_dir, "tools", "learned")
        os.makedirs(dest_tools_dir, exist_ok=True)
        for pkg_init in (os.path.join(work_dir, "tools", "__init__.py"), os.path.join(dest_tools_dir, "__init__.py")):
            with open(pkg_init, "w", encoding="utf-8") as f:
                f.write("")
        for fname in os.listdir(learned_tools_dir):
            if fname.endswith(".py") and fname != "__init__.py":
                src = os.path.join(learned_tools_dir, fname)
                if os.path.isfile(src):
                    shutil.copy2(src, os.path.join(dest_tools_dir, fname))

    with open(user_script, "w", encoding="utf-8") as f:
        f.write(code)

    runner_body = (
        "import runpy, sys\n"
        f"sys.path.insert(0, {work_dir!r})\n"
        f"runpy.run_path({user_script!r}, run_name='__main__')\n"
    )
    with open(runner_script, "w", encoding="utf-8") as f:
        f.write(runner_body)

    return runner_script


def _make_posix_preexec(timeout_seconds: int):
    if os.name != "posix":
        return None

    mem_mb = max(128, int(os.getenv("SANDBOX_MEMORY_MB", str(DEFAULT_SANDBOX_MEMORY_MB))))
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
            (resource.RLIMIT_NPROC, (max_procs, max_procs)),
        ]
        for res_key, (soft, hard) in limits:
            try:
                cur_soft, cur_hard = resource.getrlimit(res_key)
                if cur_hard != resource.RLIM_INFINITY:
                    hard = min(hard, cur_hard)
                soft = min(soft, hard)
                resource.setrlimit(res_key, (soft, hard))
            except Exception:
                # Some containers disallow lowering certain limits; enforce what kernel allows
                pass

    return _apply_limits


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
    """Non-blocking isolated Python -I subprocess sandbox with scrubbed env & resource limits."""

    async def execute_python(
        self,
        code: str,
        timeout_seconds: int = 10,
        learned_tools_dir: Optional[str] = None,
    ) -> SandboxResult:
        with tempfile.TemporaryDirectory(prefix="raone_sb_") as work_dir:
            runner_script = _populate_work_dir(work_dir, code, learned_tools_dir)
            clean_env = build_clean_sandbox_env(work_dir)
            preexec = _make_posix_preexec(timeout_seconds)

            proc: Optional[asyncio.subprocess.Process] = None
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
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=float(max(1, timeout_seconds)),
                )
                stdout = _truncate_output((stdout_b or b"").decode("utf-8", errors="replace"))
                stderr = _truncate_output((stderr_b or b"").decode("utf-8", errors="replace"))
                rc = int(proc.returncode if proc.returncode is not None else 1)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except asyncio.TimeoutError:
                if proc is not None and proc.returncode is None:
                    try:
                        if os.name == "posix":
                            os.killpg(proc.pid, signal.SIGKILL)
                        else:
                            proc.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        pass
                msg = "ExecutionError: Sandbox subprocess exceeded timeout limit."
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
            except Exception as exc:
                msg = f"SandboxCrash: {str(exc)}"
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
            _populate_work_dir(work_dir, code, learned_tools_dir)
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

            proc: Optional[asyncio.subprocess.Process] = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={"PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin")},
                )
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=float(max(1, timeout_seconds) + 5),
                )
                stdout = _truncate_output((stdout_b or b"").decode("utf-8", errors="replace"))
                stderr = _truncate_output((stderr_b or b"").decode("utf-8", errors="replace"))
                rc = int(proc.returncode if proc.returncode is not None else 1)
                return SandboxResult(
                    success=(rc == 0),
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=rc,
                    traceback_text=stderr if rc != 0 else "",
                )
            except asyncio.TimeoutError:
                if proc is not None and proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                msg = "ExecutionError: Docker sandbox exceeded timeout limit."
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=124, traceback_text=msg)
            except Exception as exc:
                msg = f"DockerSandboxCrash: {str(exc)}"
                return SandboxResult(success=False, stdout="", stderr=msg, exit_code=1, traceback_text=msg)


def _discover_default_learned_tools_dir() -> Optional[str]:
    for candidate in ("tools/learned", "ra_one_core/tools/learned"):
        abs_cand = os.path.abspath(candidate)
        if os.path.isdir(abs_cand):
            return abs_cand
    return None


def select_sandbox_backend() -> SandboxBackend:
    mode = os.getenv("RA_ONE_SANDBOX_BACKEND", "auto").strip().lower()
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

    # Fallback if somehow invoked from inside a running event loop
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
