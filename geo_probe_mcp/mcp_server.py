#!/usr/bin/env python3
"""
Minimal zero-dependency read-only MCP stdio server for TopGEOClaim GEO Signal Probe.
Exposes one tool: inspect_geo_signals(url: str).
Enforces a 64 KiB max physical input line limit (in UTF-8 bytes), discarding
any oversized line through its terminating newline before reading the next message,
and safely ignoring blank lines without terminating the server.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, BinaryIO

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from geo_probe import _sanitize_error_message, inspect_site  # noqa: E402

MAX_LINE_BYTES = 65536
_DRAIN_CHUNK_BYTES = 16384
SERVER_INFO = {"name": "topgeoclaim-geo-probe", "version": "0.1.0"}
TOOL_DEF = {
    "name": "inspect_geo_signals",
    "description": (
        "Inspect observable public AI-search technical readability signals "
        "(robots.txt AI crawler rules, llms.txt, sitemap.xml, meta description, JSON-LD) "
        "on a public HTTP/HTTPS URL (query strings are stripped). "
        "Read-only; score is a rule count, not a ranking or citation prediction."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Public website URL to inspect, e.g. https://example.com",
            }
        },
        "required": ["url"],
    },
}


def send_response(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle_request(req: dict[str, Any]) -> None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        send_response({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        })
    elif method == "notifications/initialized":
        return
    elif method == "tools/list":
        send_response({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": [TOOL_DEF]},
        })
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name != "inspect_geo_signals":
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            })
            return
        try:
            data = inspect_site(str(args.get("url", "")))
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}]
                },
            })
        except Exception as err:
            send_response({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [
                        {"type": "text", "text": json.dumps({"error": _sanitize_error_message(err)}, ensure_ascii=False)}
                    ],
                },
            })
    elif req_id is not None:
        send_response({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        })


def _send_oversized_error() -> None:
    send_response({
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": -32600, "message": f"Request line exceeds {MAX_LINE_BYTES} byte limit."},
    })


def read_bounded_line(stream: BinaryIO, max_bytes: int = MAX_LINE_BYTES) -> tuple[bytes | None, bool]:
    """
    Read one physical newline-delimited line from a binary stream.
    Returns (line_bytes, oversized):
    - (None, False) on EOF
    - (b"", False) on an empty physical line (not EOF)
    - (line_bytes, False) when payload (excluding trailing \\r\\n) <= max_bytes
    - (None, True) when payload exceeds max_bytes, after discarding the rest of the physical line
    """
    chunk = stream.readline(max_bytes + 2)
    if not chunk:
        return None, False

    if chunk.endswith(b"\n"):
        payload = chunk.rstrip(b"\r\n")
        if len(payload) > max_bytes:
            return None, True
        return payload, False

    # No newline yet: either EOF on last line or line exceeds max_bytes + 2
    if len(chunk) <= max_bytes:
        return chunk.rstrip(b"\r\n"), False

    # Line exceeds limit: drain and discard until '\n' or EOF
    while True:
        tail = stream.readline(_DRAIN_CHUNK_BYTES)
        if not tail or tail.endswith(b"\n"):
            break
    return None, True


def process_raw_line(line: str | bytes) -> None:
    raw_bytes = line.encode("utf-8") if isinstance(line, str) else line
    payload = raw_bytes.rstrip(b"\r\n")
    if len(payload) > MAX_LINE_BYTES:
        _send_oversized_error()
        return
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        send_response({
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32700, "message": "Invalid UTF-8 in request line."},
        })
        return
    stripped = text.strip()
    if not stripped:
        return
    try:
        req = json.loads(stripped)
    except json.JSONDecodeError:
        send_response({
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32700, "message": "Parse error: invalid JSON."},
        })
        return
    if isinstance(req, dict):
        handle_request(req)


def run_stdio(stream: BinaryIO) -> int:
    while True:
        line_bytes, oversized = read_bounded_line(stream, MAX_LINE_BYTES)
        if oversized:
            _send_oversized_error()
            continue
        if line_bytes is None:
            break
        if line_bytes == b"":
            continue
        process_raw_line(line_bytes)
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    return run_stdio(sys.stdin.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
