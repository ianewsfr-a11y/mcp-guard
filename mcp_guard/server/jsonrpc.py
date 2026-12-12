"""Dispatch for the stdio MCP server: one JSON-RPC message in, one response
out. Pure (no I/O); the stdio loop lives in `app`. Limits mirror the client
side in `live/`. Supported methods: initialize, ping, tools/list, tools/call;
notifications get no reply; anything else is method-not-found.
"""

from __future__ import annotations

from typing import Any

from .. import __version__
from ..live.protocol import PROTOCOL_VERSION
from ..models import ConfigFormatError
from ..text import printable
from .tools import Tool, ToolInputError

METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
_SERVER_INFO = {"name": "mcp-guard", "version": __version__}


class Dispatcher:
    def __init__(self, tools: list[Tool]) -> None:
        self._tools = {tool.name: tool for tool in tools}

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Response for one message, or None for a notification (no `id`)."""
        msg_id = message.get("id")
        if msg_id is None:  # notification: never answered
            return None
        method = message.get("method")
        if method == "initialize":
            return _ok(msg_id, self._initialize())
        if method == "ping":
            return _ok(msg_id, {})
        if method == "tools/list":
            return _ok(msg_id, {"tools": [tool.schema for tool in self._tools.values()]})
        if method == "tools/call":
            return self._call(msg_id, message.get("params") or {})
        return _error(msg_id, METHOD_NOT_FOUND, f"method not found: {printable(str(method), 80)}")

    @staticmethod
    def _initialize() -> dict[str, Any]:
        return {"protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": _SERVER_INFO}

    def _call(self, msg_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        tool = self._tools.get(name) if isinstance(name, str) else None
        if tool is None:
            return _error(msg_id, INVALID_PARAMS, f"unknown tool: {printable(str(name), 80)}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _error(msg_id, INVALID_PARAMS, "arguments must be a JSON object")
        try:
            text = tool.run(arguments)
        except (ToolInputError, ConfigFormatError) as exc:
            return _ok(msg_id, _content(printable(str(exc), 300), is_error=True))
        return _ok(msg_id, _content(text, is_error=False))


def _ok(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _content(text: str, is_error: bool) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}
