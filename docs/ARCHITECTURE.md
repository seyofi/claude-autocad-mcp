# Architecture — POC-01 and the planned product

> **Historical record (POC-01, 2026-11-30).** This document describes the first phase: a server with one tool and no AutoCAD connection.
> The current state, six read-only tools and the AutoCAD plug-in, is described in [AUTOCAD_READ_CONNECTOR.md](AUTOCAD_READ_CONNECTOR.md); the security
> properties that hold today are in [SECURITY.md](../SECURITY.md).

## 1. What exists today (POC-01)

```
 Host (future: Claude Desktop)           Local process, same user, no elevation
 ┌──────────────────────────┐   stdin/stdout    ┌────────────────────────────────────────────┐
 │ MCP client               │ ◀──────────────▶ │ python.exe -I -m claude_cad_bridge.server  │
 │ (spawns + owns the pipes)│  newline-delimited│  mcp.server.lowlevel.Server                │
 └──────────────────────────┘   JSON-RPC 2.0    │   ├─ tools/list  → REGISTRY (1 tool)       │
                                    stderr ───▶ │   └─ tools/call  → strict gate → handler    │
                                  (diagnostics) └────────────────────────────────────────────┘
                                                  no files · no shell · no sockets · no AutoCAD
```

### Components

| Module | Responsibility |
|--------|----------------|
| `server.py` | Builds the low-level SDK `Server`, registers **only** `on_list_tools` and `on_call_tool`, runs it over the SDK's `stdio_server()`. `main()` takes only `--version`. |
| `config.py` | Identity constants, **hard-coded capability gates**, the tool allow-list, logging setup (stderr; opt-in rotating file under `logs\`). Nothing here is read from MCP requests. |
| `tools/base.py` | `ToolSpec` (frozen dataclass), closed-schema policy check, raw-argument validation (`jsonschema`, Draft 2020-12), output validation. Error text never echoes caller data. |
| `tools/health.py` | `cad_health_check` handler and its input/output JSON Schemas. Pure function — no I/O. |
| `tools/__init__.py` | `REGISTRY` (a read-only `MappingProxyType`) and `verify_registry()` (fail-closed at start-up). |

### Request path for `tools/call`

1. SDK parses/validates the JSON-RPC envelope (`CallToolRequestParams`: `name: str`, `arguments: dict | None`) — malformed → `-32602`.
2. `REGISTRY.get(name)` — exact-match dictionary lookup (no `getattr`, no import-by-name). Miss → `MCPError(-32602, "Unknown tool")`; handler never runs.
3. `validate_arguments()` against the closed input schema. Violation → `isError: true` result with a value-free message; handler never runs.
4. Handler runs; the result is validated against the output schema (fail closed) and returned as both `structuredContent` and a JSON text block.
5. Any unexpected exception → generic `isError` result; details only on stderr.

### Why the low-level `Server` instead of `MCPServer`

Verified by experiment (`probe1`, 2026-11-30): the SDK's high-level `MCPServer` publishes `{"type":"object","properties":{}}` and
**silently accepts and drops extra arguments**. The task requires rejecting unexpected arguments with strict schemas. The low-level
`Server` is a public, documented API; it also registers *only* the handlers we pass, so unregistered methods (resources, prompts, …)
return *Method not found* and the initialize result advertises only `tools`.

### Deviations from the suggested layout (all additive)

| Addition | Justification |
|----------|---------------|
| `tools/base.py` | Keeps `ToolSpec` and validators importable by both `health.py` and `tools/__init__.py` without a circular import. |
| `tests/conftest.py` | Shared stdio-session harness used by all test modules. |
| `tests/test_environment.py` | Required "environment tests" (venv, pins, PowerShell launch, no elevation). |
| `requirements-lock.txt` | "Record dependency versions" — full transitive freeze. |
| `docs/CLAUDE_DESKTOP_INTEGRATION.md` | The required integration proposal. |
| `logs/.gitkeep` | Keeps the (empty) controlled log directory under version control. |
| `ENVIRONMENT.txt` (pre-existing) | Not mine; preserved. |

## 2. Planned product architecture (NOT implemented — for orientation only)

```
Claude Desktop ─ MCP STDIO ─▶ Python MCP server ─ controlled local IPC ─▶ C# AutoCAD .NET connector ─▶ AutoCAD drawing database
                                   │                                           (runs INSIDE the AutoCAD process,
                                   └─ validation / audit / approval engines     supported AutoCAD .NET APIs only)
```

Future components: AutoCAD .NET connector · AutoCAD LISP adapter · engineering geometry engine · Saudi Building Code compliance
engine · drawing validation engine · audit & approval engine. **MCP itself cannot manipulate drawings**; the connector is a
separate, later phase. Non-negotiable design constraints carried forward from POC-01:

* The Python MCP server stays a thin, allow-listed façade: typed tools only, never arbitrary AutoCAD commands, LISP strings or shell.
* IPC between server and connector: local-only (named pipe with an ACL restricted to the current user, or similar), authenticated,
  versioned, size-limited; no TCP listener.
* Read-only by default. Any write capability is a separate, explicitly enabled tool with human approval, dry-run/preview, backup,
  and an append-only audit record — and gets its own threat-model update **before** it is written.
* Compliance rules are data, not code, and stay inactive until verified (see §3).

## 3. Saudi Building Code scope rule (future; out of scope for POC-01)

A requirement may become an *active* validation rule only when: (1) official source identified; (2) applicable edition identified;
(3) exact clause/table verified; (4) applicability conditions defined; (5) exceptions documented; (6) units and calculation method
verified; (7) verification status recorded — one of `VERIFIED`, `UNVERIFIED`, `CONDITIONAL`, `NOT_APPLICABLE`, `SUPERSEDED`.
Disciplines to cover: architectural, structural, electrical, mechanical, plumbing/sanitary, fire & life safety, energy, green building,
existing buildings, special systems. **No numerical requirement and no compliance claim exists anywhere in POC-01.**
