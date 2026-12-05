import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from http import HTTPStatus
from typing import Any, Optional

from env_manager import load_environment
from redaction import install_log_redaction
from sandbox import SubprocessSandboxBackend

load_environment()
install_log_redaction()

logger = logging.getLogger("ra_one.sandbox_runner")

MAX_REQUEST_BYTES = 768 * 1024
MAX_CODE_BYTES = 256 * 1024
MAX_LEARNED_TOOLS_COUNT = 16
MAX_SINGLE_TOOL_BYTES = 64 * 1024
MAX_TOTAL_TOOLS_BYTES = 256 * 1024
MAX_SANDBOX_FILES_COUNT = 32
MAX_TOTAL_SANDBOX_FILES_BYTES = 512 * 1024
DEFAULT_MAX_CONCURRENT = 4
SAFE_TOOL_FILENAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\.py$")
SAFE_SANDBOX_RELPATH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")


def generate_runner_secret(num_bytes: int = 32) -> str:
    """Generate a dedicated high-entropy runner secret independent of API tokens."""
    return secrets.token_urlsafe(max(24, int(num_bytes)))


def _verify_runner_token(provided: str, expected: str) -> bool:
    """Fail-closed constant-time verification for sandbox runner authentication."""
    exp = (expected or "").strip()
    prov = (provided or "").strip()
    if not exp or not prov:
        return False
    p_dig = hashlib.sha256(prov.encode("utf-8")).digest()
    e_dig = hashlib.sha256(exp.encode("utf-8")).digest()
    return hmac.compare_digest(p_dig, e_dig)


def validate_runner_startup(env: Optional[dict[str, str]] = None) -> str:
    """Validate mandatory runner startup config. Fails closed when secret is absent."""
    source = env if env is not None else os.environ
    secret = (source.get("RA_ONE_SANDBOX_SECRET") or "").strip()
    if not secret:
        raise RuntimeError(
            "FATAL: RA_ONE_SANDBOX_SECRET is required and cannot be empty; refusing to start unauthenticated sandbox_runner."
        )
    api_tok = (source.get("RA_ONE_API_TOKEN") or "").strip()
    if api_tok and hmac.compare_digest(secret, api_tok):
        raise RuntimeError(
            "FATAL: RA_ONE_SANDBOX_SECRET must be dedicated and independent from RA_ONE_API_TOKEN."
        )
    if len(secret) < 16:
        logger.warning("RA_ONE_SANDBOX_SECRET is shorter than 16 characters; rotate to generate_runner_secret().")
    return secret


class RunnerExecutionLimiter:
    """Tracks concurrency cap and active execution IDs for clean lifecycle accounting."""

    def __init__(self, max_concurrent: int = DEFAULT_MAX_CONCURRENT) -> None:
        self.max_concurrent = max(1, int(max_concurrent))
        self.active: dict[str, float] = {}

    def try_acquire(self, exec_id: str) -> bool:
        if len(self.active) >= self.max_concurrent:
            return False
        self.active[exec_id] = time.time()
        return True

    def release(self, exec_id: str) -> None:
        self.active.pop(exec_id, None)


_DEFAULT_LIMITER = RunnerExecutionLimiter(
    max_concurrent=max(1, int(os.getenv("SANDBOX_RUNNER_MAX_CONCURRENT", str(DEFAULT_MAX_CONCURRENT))))
)


def _validate_execute_payload(payload: Any) -> tuple[bool, int, str, dict[str, Any]]:
    if not isinstance(payload, dict):
        return False, HTTPStatus.BAD_REQUEST, "JSON body must be an object", {}

    raw_code = payload.get("code")
    if not isinstance(raw_code, str) or not raw_code.strip():
        return False, HTTPStatus.BAD_REQUEST, "Missing or non-string 'code' field", {}
    if len(raw_code.encode("utf-8", errors="replace")) > MAX_CODE_BYTES:
        return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Code payload exceeds size limit", {}

    try:
        timeout_seconds = max(1, min(60, int(payload.get("timeout_seconds", 10))))
    except (TypeError, ValueError):
        return False, HTTPStatus.BAD_REQUEST, "Invalid timeout_seconds", {}

    raw_tools = payload.get("learned_tools")
    learned_tools: dict[str, str] = {}
    if raw_tools is not None:
        if not isinstance(raw_tools, dict):
            return False, HTTPStatus.BAD_REQUEST, "learned_tools must be an object", {}
        if len(raw_tools) > MAX_LEARNED_TOOLS_COUNT:
            return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Too many learned_tools dependencies", {}
        total_tool_bytes = 0
        for k, v in raw_tools.items():
            if not isinstance(k, str) or not isinstance(v, str):
                return False, HTTPStatus.BAD_REQUEST, "learned_tools entries must map filename to source string", {}
            if not SAFE_TOOL_FILENAME_RE.match(k) or k == "__init__.py":
                return False, HTTPStatus.BAD_REQUEST, f"Invalid learned tool filename: {k[:40]}", {}
            b_len = len(v.encode("utf-8", errors="replace"))
            if b_len > MAX_SINGLE_TOOL_BYTES:
                return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"Tool '{k}' exceeds per-tool size cap", {}
            total_tool_bytes += b_len
            if total_tool_bytes > MAX_TOTAL_TOOLS_BYTES:
                return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Total learned_tools payload exceeds size limit", {}
            learned_tools[k] = v

    raw_files = payload.get("files")
    sandbox_files: dict[str, str] = {}
    if raw_files is not None:
        if not isinstance(raw_files, dict):
            return False, HTTPStatus.BAD_REQUEST, "files must be an object", {}
        if len(raw_files) > MAX_SANDBOX_FILES_COUNT:
            return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Too many sandbox files", {}
        total_file_bytes = 0
        for rel_k, rel_v in raw_files.items():
            if not isinstance(rel_k, str) or not isinstance(rel_v, str):
                return False, HTTPStatus.BAD_REQUEST, "files entries must map relative path to text", {}
            norm_k = rel_k.replace("\\", "/").strip()
            if (
                not norm_k
                or norm_k.startswith("/")
                or ".." in norm_k.split("/")
                or not SAFE_SANDBOX_RELPATH_RE.match(norm_k)
            ):
                return False, HTTPStatus.BAD_REQUEST, f"Unsafe sandbox file path: {rel_k[:40]}", {}
            f_len = len(rel_v.encode("utf-8", errors="replace"))
            if f_len > MAX_SINGLE_TOOL_BYTES:
                return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"File '{norm_k}' exceeds size cap", {}
            total_file_bytes += f_len
            if total_file_bytes > MAX_TOTAL_SANDBOX_FILES_BYTES:
                return False, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Total sandbox files payload exceeds limit", {}
            sandbox_files[norm_k] = rel_v

    return True, HTTPStatus.OK, "", {
        "code": raw_code,
        "timeout_seconds": timeout_seconds,
        "learned_tools": learned_tools,
        "files": sandbox_files,
    }


async def _send_json(
    writer: asyncio.StreamWriter,
    status: HTTPStatus,
    payload: dict[str, Any],
    extra_headers: Optional[dict[str, str]] = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    extra = "".join(f"{k}: {v}\r\n" for k, v in (extra_headers or {}).items())
    headers = (
        f"HTTP/1.1 {status.value} {status.phrase}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"{extra}"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(headers + body)
    await writer.drain()
    writer.close()
    with contextlib.suppress(OSError, RuntimeError):
        await writer.wait_closed()


async def handle_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    limiter: Optional[RunnerExecutionLimiter] = None,
) -> None:
    backend = SubprocessSandboxBackend()
    active_limiter = limiter or _DEFAULT_LIMITER
    expected_secret = os.getenv("RA_ONE_SANDBOX_SECRET", "").strip()

    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    except Exception:
        writer.close()
        return

    head_text = raw_head.decode("latin-1", errors="replace")
    lines = head_text.split("\r\n")
    req_line = lines[0].split(" ", 2)
    if len(req_line) < 2:
        await _send_json(writer, HTTPStatus.BAD_REQUEST, {"error": "Malformed HTTP request line"})
        return

    method, path = req_line[0].upper(), req_line[1].split("?", 1)[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if method == "GET" and path == "/health":
        await _send_json(
            writer,
            HTTPStatus.OK,
            {
                "status": "online" if expected_secret else "misconfigured",
                "service": "sandbox_runner",
                "auth_configured": bool(expected_secret),
                "active_executions": len(active_limiter.active),
                "max_concurrent": active_limiter.max_concurrent,
            },
        )
        return

    if method != "POST" or path != "/execute":
        await _send_json(writer, HTTPStatus.NOT_FOUND, {"error": "Not found"})
        return

    if not _verify_runner_token(headers.get("x-sandbox-token", ""), expected_secret):
        await _send_json(writer, HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized sandbox token"})
        return

    try:
        content_length = int(headers.get("content-length", "0"))
    except ValueError:
        await _send_json(writer, HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
        return

    if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
        await _send_json(writer, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload out of bounds"})
        return

    try:
        raw_body = await asyncio.wait_for(reader.readexactly(content_length), timeout=5.0)
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        await _send_json(writer, HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
        return

    ok_payload, err_status, err_msg, clean = _validate_execute_payload(payload)
    if not ok_payload:
        await _send_json(writer, HTTPStatus(err_status), {"error": err_msg})
        return

    exec_id = f"sbx_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
    if not active_limiter.try_acquire(exec_id):
        await _send_json(
            writer,
            HTTPStatus.TOO_MANY_REQUESTS,
            {"error": "Sandbox runner concurrency limit reached; retry shortly."},
            extra_headers={"Retry-After": "2"},
        )
        return

    try:
        res = await backend.execute_python(
            code=clean["code"],
            timeout_seconds=clean["timeout_seconds"],
            learned_tool_sources=clean["learned_tools"],
            sandbox_files=clean.get("files") or None,
        )
        await _send_json(
            writer,
            HTTPStatus.OK,
            {
                "execution_id": exec_id,
                "success": res.success,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "exit_code": res.exit_code,
                "traceback_text": res.traceback_text,
            },
        )
    except Exception as exc:
        await _send_json(
            writer,
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {"execution_id": exec_id, "error": f"Runner execution failure: {type(exc).__name__}"},
        )
    finally:
        active_limiter.release(exec_id)


async def main() -> None:
    validate_runner_startup()
    host = os.getenv("SANDBOX_RUNNER_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.getenv("SANDBOX_RUNNER_PORT", "8090"))
    max_conc = max(1, int(os.getenv("SANDBOX_RUNNER_MAX_CONCURRENT", str(DEFAULT_MAX_CONCURRENT))))
    limiter = RunnerExecutionLimiter(max_concurrent=max_conc)

    async def _conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await handle_connection(reader, writer, limiter=limiter)

    server = await asyncio.start_server(_conn, host, port)
    logger.info("sandbox_runner listening on %s:%s (max_concurrent=%s)", host, port, max_conc)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
