"""Client side of the read-only AutoCAD connection (MCP server end of CCB-IPC/3).

The protocol itself lives in ``claude_cad_bridge.ipc_protocol`` (pure, transport-free). This package adds only what needs the
operating system: reading the discovery record, opening the named pipe and asking Windows who is on the other end.
"""

from __future__ import annotations

from claude_cad_bridge.autocad_client.session import ConnectorError, call

__all__ = ["ConnectorError", "call"]
