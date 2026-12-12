"""`mcp-guard serve`: the read-only MCP server over stdio.

stdout carries only JSON-RPC lines; diagnostics (if any) go to stderr. The
loop reads newline-delimited JSON, dispatches it, and writes one line per
response (notifications produce none).
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .jsonrpc import Dispatcher
from .tools import AUDIT_CLIENT_CONFIG, AUDIT_TOOLS_LIST, CAPABILITY_VOCABULARY, Tool

MAX_LINE_BYTES = 2_000_000  # a single JSON-RPC line
PARSE_ERROR = -32700


def build_tools() -> list[Tool]:
    return [AUDIT_TOOLS_LIST, AUDIT_CLIENT_CONFIG, CAPABILITY_VOCABULARY]


def serve(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Serve until stdin closes. Returns an exit code (0)."""
    source = stdin if stdin is not None else sys.stdin
    sink = stdout if stdout is not None else sys.stdout
    dispatcher = Dispatcher(build_tools())
    for raw in source:
        line = raw.strip()
        if not line:
            continue
        response = _dispatch_line(dispatcher, line)
        if response is not None:
            sink.write(json.dumps(response) + "\n")
            sink.flush()
    return 0


def _dispatch_line(dispatcher: Dispatcher, line: str) -> dict[str, Any] | None:
    if len(line.encode("utf-8")) > MAX_LINE_BYTES:
        return _parse_error("message too large")
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        return _parse_error("parse error")
    if not isinstance(message, dict):
        return _parse_error("parse error")
    return dispatcher.handle(message)


def _parse_error(message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": None, "error": {"code": PARSE_ERROR, "message": message}}
