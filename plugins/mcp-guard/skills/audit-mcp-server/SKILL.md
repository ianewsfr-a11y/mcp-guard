---
name: audit-mcp-server
description: Audit an MCP server with mcp-guard before trusting it. Use when the user asks to check, review, or vet an MCP server, its tools, its readOnlyHint/annotations, or a client config (mcp.json) — or before connecting a new or updated MCP server to an agent. Static only: it analyses declarations, it does not run the server.
---

# Audit an MCP server with mcp-guard

This plugin bundles the **mcp-guard** read-only MCP server (`plugin:mcp-guard:guard`).
Use its tools to judge what a server's tools can do, from their declarations alone —
no server is launched, no network call is made, no file is read.

## Tools

- `mcp__plugin_mcp-guard_guard__audit_tools_list` — pass a `tools/list` (a
  `{"tools": [...]}` object, a bare array, or its JSON text) as `tools_list`.
- `mcp__plugin_mcp-guard_guard__audit_client_config` — pass a client config
  (e.g. an `mcp.json`, as a JSON object or string) as `config`.
- `mcp__plugin_mcp-guard_guard__capability_vocabulary` — the keyword vocabulary
  used to tag capabilities (no argument).

## How to use it

1. Get the server's declarations: its `tools/list` response, or the user's MCP
   client config. If you only have a running server, ask the user to share its
   `tools/list`, or paste the relevant `mcp.json` block.
2. Call `audit_tools_list` (or `audit_client_config`). The result is a JSON
   report: per-tool capabilities (`reads_private`, `ingests_untrusted`,
   `sends_external`) with confidence, the combined `agent-exfiltration-surface`
   verdict, and any `tool-poisoning` findings.
3. Summarise for the user: lead with the verdict (is there an exfiltration path?),
   then flag any poisoned tool descriptions, then the per-tool capabilities.

## What it is and is not

- It is a **static, declaration-level** check: fast, deterministic, offline.
- It does **not** run the server's tools, catch runtime/logic bugs, or inspect
  the server's launch scope. For rug-pull detection (a server changing its tools
  between sessions) and server-scope checks, use the `mcp-guard` CLI directly
  (`mcp-guard inspect --lock`, `mcp-guard proxy`). Treat this as a first pass,
  not a guarantee.

## Prerequisite

The tools come from the `mcp-guard` command, installed separately:
`pip install mcp-guard-audit` (or `uv tool install mcp-guard-audit`). If the
tools are missing from `/mcp`, the command is not on PATH.
