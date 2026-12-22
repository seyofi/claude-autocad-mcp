"""G1A: pure-Python protocol library for the future AutoCAD connector (docs/AUTOCAD_CONNECTOR_PROTOCOL.md).

Scope (owner authorisation G1A): framing, strict parsing/schemas, HMAC handshake, replay/sequence rules, limits,
timeouts (injected clock), hash-chained audit and a fake in-memory peer used by the tests.
There is deliberately NO transport here: no IPC endpoint, network, file, process or CAD-application access, and
nothing in this package is imported by the MCP server, registered as a tool, or able to change a capability flag.
"""
