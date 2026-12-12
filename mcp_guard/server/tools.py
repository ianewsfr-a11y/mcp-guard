"""The read-only audit tools the MCP server exposes.

Each tool reuses the static analyzer (`run_audit` with no live results): no
server is launched, no network call is made, no file is read. Arguments are
bounded and may be a JSON value or a JSON string.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import renderer
from ..capabilities import VOCABULARY
from ..pipeline import run_audit
from ..rules import DEFAULT_RULESET
from ..text import printable

MAX_INPUT_BYTES = 1_000_000  # bound a single tool argument


class ToolInputError(Exception):
    """The argument given to a tool is missing, too large, or not JSON."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    run: Callable[[dict[str, Any]], str]

    @property
    def schema(self) -> dict[str, Any]:
        """The tools/list entry. The audit tools are read-only and closed-world
        (they analyse text, they do not reach out), declared so a client — and
        mcp-guard auditing itself — can see it."""
        return {"name": self.name, "description": self.description,
                "inputSchema": self.input_schema,
                "annotations": {"readOnlyHint": True, "openWorldHint": False}}


def _json_arg(arguments: dict[str, Any], key: str) -> Any:
    """A required argument that is a JSON object/array, or a JSON string of one."""
    value = arguments.get(key)
    if value is None:
        raise ToolInputError(f"missing required argument: {key}")
    if isinstance(value, str):
        if len(value.encode("utf-8")) > MAX_INPUT_BYTES:
            raise ToolInputError(f"{key} is too large")
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ToolInputError(f"{key} is not valid JSON: {printable(str(exc), 120)}") from exc
    if isinstance(value, (dict, list)):
        if len(json.dumps(value).encode("utf-8")) > MAX_INPUT_BYTES:
            raise ToolInputError(f"{key} is too large")
        return value
    raise ToolInputError(f"{key} must be a JSON object, array, or string")


def _audit(data: Any, source: str) -> str:
    run = run_audit(data, source, DEFAULT_RULESET, None, None, True)
    return renderer.entries_to_json(run.entries, run.combined)


def _audit_tools_list(arguments: dict[str, Any]) -> str:
    return _audit(_json_arg(arguments, "tools_list"), "tools/list")


def _audit_client_config(arguments: dict[str, Any]) -> str:
    return _audit(_json_arg(arguments, "config"), "mcp.json")


def _capability_vocabulary(arguments: dict[str, Any]) -> str:
    return json.dumps({"keywords": sorted(VOCABULARY)}, indent=2)


_JSON_INPUT = {"type": ["object", "array", "string"]}

AUDIT_TOOLS_LIST = Tool(
    name="audit_tools_list",
    description=('Audit an MCP tools/list (a {"tools": [...]} object, a bare array, or its JSON '
                "text) and return the findings as JSON: each tool's capabilities, the combined "
                "agent-exfiltration-surface verdict, and tool-poisoning. Static only: no server "
                "is started or contacted."),
    input_schema={"type": "object",
                  "properties": {"tools_list": _JSON_INPUT},
                  "required": ["tools_list"]},
    run=_audit_tools_list)

AUDIT_CLIENT_CONFIG = Tool(
    name="audit_client_config",
    description=("Audit an MCP client configuration (for example a Claude Desktop or Cursor "
                "mcp.json, as JSON) and return the findings as JSON. Static only: the servers it "
                "declares are never launched."),
    input_schema={"type": "object",
                  "properties": {"config": _JSON_INPUT},
                  "required": ["config"]},
    run=_audit_client_config)

CAPABILITY_VOCABULARY = Tool(
    name="capability_vocabulary",
    description=("Return the keyword vocabulary mcp-guard uses to tag tool capabilities "
                "(reads_private, ingests_untrusted, sends_external). Takes no argument."),
    input_schema={"type": "object", "properties": {}},
    run=_capability_vocabulary)
