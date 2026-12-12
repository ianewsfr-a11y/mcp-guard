# mcp-guard — Claude Code plugin

Audit MCP servers from inside your agent. This plugin registers the **mcp-guard**
read-only MCP server (`plugin:mcp-guard:guard`) and a skill, `audit-mcp-server`,
that tells the model when and how to use it.

The server exposes mcp-guard's static analysis as MCP tools: tool capabilities
(`reads_private` / `ingests_untrusted` / `sends_external`), the combined
`agent-exfiltration-surface` verdict, and tool-poisoning detection. It starts no
server, makes no network call and reads no file.

## Prerequisite

The plugin runs the `mcp-guard` command, which is **not** installed by
`/plugin install`. Install the Python package first and make sure it is on PATH:

```bash
pip install mcp-guard-audit        # or: uv tool install mcp-guard-audit
mcp-guard --version                # confirm it resolves from a fresh terminal
```

On Windows, the Python `Scripts` directory must be on PATH.

## Install

```text
/plugin marketplace add ianewsfr-a11y/mcp-guard
/plugin install mcp-guard@mcp-guard-marketplace
```

Then check the tools are live with `/mcp` — you should see `plugin:mcp-guard:guard`.

## Tools

- `mcp__plugin_mcp-guard_guard__audit_tools_list` — audit a `tools/list`.
- `mcp__plugin_mcp-guard_guard__audit_client_config` — audit a client config (e.g. `mcp.json`).
- `mcp__plugin_mcp-guard_guard__capability_vocabulary` — the capability keyword vocabulary.

For rug-pull detection and server-scope checks, use the `mcp-guard` CLI directly
(`mcp-guard inspect --lock`, `mcp-guard proxy`). See the
[main README](https://github.com/ianewsfr-a11y/mcp-guard).
