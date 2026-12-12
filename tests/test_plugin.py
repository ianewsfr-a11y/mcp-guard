"""The Claude Code plugin manifests are config, not Python, so these tests
guard against a typo that would silently break installation: valid JSON, the
required keys, and — crucially — that the MCP server they launch matches a real
mcp-guard command."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_guard import __version__
from mcp_guard.cli import cli

REPO = Path(__file__).resolve().parents[1]
PLUGIN = REPO / "plugins" / "mcp-guard"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_marketplace_points_at_the_plugin() -> None:
    market = _load(REPO / ".claude-plugin" / "marketplace.json")
    assert market["name"] and market["owner"]["name"]
    sources = {p["source"] for p in market["plugins"]}
    assert "./plugins/mcp-guard" in sources
    assert (PLUGIN / ".claude-plugin" / "plugin.json").is_file()


def test_plugin_manifest_is_valid() -> None:
    manifest = _load(PLUGIN / ".claude-plugin" / "plugin.json")
    assert manifest["name"] == "mcp-guard"
    assert manifest["version"] == __version__  # keep the plugin pinned to the package
    for forbidden in (" ", "@", ":", "/", "\\"):
        assert forbidden not in manifest["name"]


def test_bundled_mcp_server_launches_a_real_command() -> None:
    mcp = _load(PLUGIN / ".mcp.json")
    server = mcp["mcpServers"]["guard"]
    assert server["command"] == "mcp-guard"
    assert server["args"] == ["serve"]
    assert "serve" in cli.commands  # the command the plugin invokes must exist


def test_skill_has_frontmatter() -> None:
    skill = (PLUGIN / "skills" / "audit-mcp-server" / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---")
    header = skill.split("---", 2)[1]
    assert "name: audit-mcp-server" in header
    assert "description:" in header
