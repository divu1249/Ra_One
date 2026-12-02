import asyncio
import hashlib
import hmac
import json
import os
from http import HTTPStatus
from typing import Any

from sandbox import SubprocessSandboxBackend


MAX_REQUEST_BYTES = 512 * 1024


def _verify_runner_token(provided: str, expected: str) -> bool:
    if not expected:
        return True
    if not provided:
        return False
    p_dig = hashlib.sha256(provided.encode("utf-8")).digest()
    e_dig = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(p_dig, e_dig)


async def _send_json(writer: asyncio.StreamWriter, status: HTTPStatus, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status.value} {status.phrase}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(headers + body)
    await writer.drain()
    writer.close()


async def handle_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    backend = SubprocessSandboxBackend()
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
        await _send_json(writer, HTTPStatus.OK, {"status": "online", "service": "sandbox_runner"})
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

    code = str(payload.get("code", ""))
    timeout_seconds = max(1, min(60, int(payload.get("timeout_seconds", 10))))
    raw_tools = payload.get("learned_tools")
    learned_tools = (
        {str(k): str(v) for k, v in raw_tools.items()}
        if isinstance(raw_tools, dict)
        else None
    )

    res = await backend.execute_python(
        code=code,
        timeout_seconds=timeout_seconds,
        learned_tool_sources=learned_tools,
    )
    await _send_json(
        writer,
        HTTPStatus.OK,
        {
            "success": res.success,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "exit_code": res.exit_code,
            "traceback_text": res.traceback_text,
        },
    )


async def main() -> None:
    host = os.getenv("SANDBOX_RUNNER_HOST", "0.0.0.0").strip() or "0.0.0.0"
    port = int(os.getenv("SANDBOX_RUNNER_PORT", "8090"))
    server = await asyncio.start_server(handle_connection, host, port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
