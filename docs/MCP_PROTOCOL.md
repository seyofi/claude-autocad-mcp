# MCP protocol notes — POC-01

> **Historical record (POC-01, 2026-11-30).** This document describes the first phase: a server with one tool and no AutoCAD connection.
> The current state, six read-only tools and the AutoCAD plug-in, is described in [AUTOCAD_READ_CONNECTOR.md](AUTOCAD_READ_CONNECTOR.md); the security
> properties that hold today are in [SECURITY.md](../SECURITY.md).

All observations below were made against the real server with the official SDK client and with raw JSON-RPC over STDIO
on 2026-11-30 (SDK `mcp` 2.3.0 / `mcp-types` 2.3.0, Python 3.13.14, Windows 11).

## Transport

* **STDIO only**, newline-delimited JSON-RPC 2.0, UTF-8. The host spawns the process and owns stdin/stdout.
* Shutdown = host closes stdin → the server logs `stdin closed; server stopped` and exits with code 0. `terminate()` also works and
  leaves no orphan processes.
* **stdout is protocol-only.** While serving, the SDK points fd 1 at stderr (and fd 0 at the null device), so even `print()` or
  `os.write(1, …)` from a handler lands on stderr (test `test_stray_print_in_a_handler_cannot_corrupt_stdout`).
* No HTTP/SSE/Streamable-HTTP code path is started; the CLI has no transport options.

## Protocol versions

The SDK serves two eras on the same connection type, decided by the client's first message:

| Era | Revisions | Observed |
|-----|-----------|----------|
| Legacy handshake (`initialize` → `notifications/initialized`) | 2025-03-26, 2025-06-18, 2025-11-25 | Raw handshakes succeed; server echoes the requested version |
| Modern, per-request envelope (no handshake) | 2026-07-28 | Official v2 `Client` negotiated `2026-07-28` |

**Observed with the real client (Claude Desktop 6.28899.6.0, 2026-11-30):** it negotiated **2025-11-25** using the legacy `initialize` handshake (app log: *"Era probe verdict: legacy"*; sequence `initialize` → `notifications/initialized` → `tools/list`; 1 tool). It did not send `server/discover` for this stdio server. Both eras are covered by tests, so
either should work.

## Capabilities advertised

`{"tools": {"listChanged": false}}` and nothing else (no resources, prompts, logging, completions, extensions).

## Methods

| Method | Behaviour |
|--------|-----------|
| `initialize` / `notifications/initialized` | Standard. `serverInfo = {name: "claude-cad-bridge", title: "Claude CAD Bridge - Saudi Engineering Edition", version: "0.1.0"}` plus short `instructions` |
| `ping` | `{}` |
| `tools/list` | One tool (below) |
| `tools/call` | See below |
| `resources/*`, `prompts/*`, `completion/complete`, `logging/setLevel`, `sampling/*`, `roots/list`, `elicitation/*`, `tasks/*` | `-32601 Method not found` |
| Unknown method | `-32601` |
| `tools/call` before `initialize` (legacy era) | `-32602 Invalid request parameters` — tool is **not** executed |
| Unknown notification / `notifications/cancelled` for an unknown id / duplicate `initialized` | Ignored: no response, no crash |
| Malformed JSON, blank line, non-object JSON, wrong `jsonrpc` version | Dropped silently by the SDK (no reply, **no crash**, server keeps serving). *Note:* JSON-RPC 2.0 suggests a `-32700` reply with `id: null`; the SDK does not send one. Safe, but a client waiting on such a request would time out |

## The tool

```
name:        cad_health_check
title:       CAD Bridge health check
annotations: readOnlyHint=true, destructiveHint=false, idempotentHint=true, openWorldHint=false
inputSchema: {"type":"object","properties":{},"additionalProperties":false}
outputSchema: closed object; required keys below; capability flags and phase are `const`
```

Result (`structuredContent`, mirrored as JSON text in `content[0]`):

```json
{"status":"ok","service":"claude-cad-bridge","version":"0.1.0","timestamp":"2026-11-30T11:16:01Z",
 "autocad_connected":false,"drawing_access_enabled":false,"drawing_write_access_enabled":false,"poc_phase":"POC-01"}
```

### Error semantics

| Situation | Result |
|-----------|--------|
| Unknown tool name (incl. case variants, whitespace, NUL, RTL/ZWSP/homoglyph characters, 10 000-char names, `""`) | JSON-RPC error `-32602 "Unknown tool"`; handler not invoked |
| Unexpected argument (any key, nested values, 500 KB / 20 MB payloads) | `isError: true`, value-free message: *"Invalid arguments for tool 'cad_health_check': … (rule: additionalProperties)…"*; handler not invoked |
| `arguments` not an object (`[]`, `"x"`, `5`, `true`) | `-32602` from SDK parameter validation |
| `arguments` omitted or `{}` | Success |
| Handler/output-schema failure (not reachable today) | Generic `isError: true`, details on stderr only |

## SDK behaviours worth knowing

* High-level `MCPServer` ignores unknown tool arguments (verified) → not used for this server.
* `ServerMiddleware` is documented as *provisional* in 2.x → not used.
* Unknown-method replies include the method name in `error.data` (echo to its own caller; it is not logged).
* v2 is a breaking release: the high-level class is `MCPServer` (formerly `FastMCP`), wire types live in `mcp-types` with snake_case
  fields, and the low-level `Server` takes `on_*` handlers in its constructor.
