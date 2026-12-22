"""``cad_health_check`` - static status report of the server.

Pure, side-effect-free status report. It performs no I/O of any kind: it does not
touch the filesystem, the network, AutoCAD or any drawing.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from claude_cad_bridge import config
from claude_cad_bridge.tools.base import ToolSpec

TOOL_NAME = "cad_health_check"

INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
}

OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "const": "ok"},
        "service": {"type": "string", "const": config.SERVER_NAME},
        "version": {"type": "string", "const": config.SERVER_VERSION},
        "timestamp": {
            "type": "string",
            "description": "UTC time of the check, ISO 8601, e.g. 2026-01-31T12:00:00Z",
            "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
        },
        "autocad_connected": {"type": "boolean", "const": False},
        "drawing_access_enabled": {"type": "boolean", "const": True},
        "drawing_write_access_enabled": {"type": "boolean", "const": False},
        "poc_phase": {"type": "string", "const": config.POC_PHASE},
    },
    "required": [
        "status",
        "service",
        "version",
        "timestamp",
        "autocad_connected",
        "drawing_access_enabled",
        "drawing_write_access_enabled",
        "poc_phase",
    ],
    "additionalProperties": False,
}


def cad_health_check(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Return the service status. ``arguments`` is always empty (schema-enforced)."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "status": "ok",
        "service": config.SERVER_NAME,
        "version": config.SERVER_VERSION,
        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "autocad_connected": config.AUTOCAD_CONNECTED,
        "drawing_access_enabled": config.DRAWING_ACCESS_ENABLED,
        "drawing_write_access_enabled": config.DRAWING_WRITE_ACCESS_ENABLED,
        "poc_phase": config.POC_PHASE,
    }


TOOL = ToolSpec(
    name=TOOL_NAME,
    title="CAD Bridge health check",
    description=(
        "Read-only status report of the Claude CAD Bridge POC server: service name, version, "
        "UTC timestamp, current PoC phase, and the capability flags (standing AutoCAD connection, drawing "
        "read access, drawing write access). Read access is on, write access is off, and there is never a "
        "standing connection. It does not probe AutoCAD: to see whether AutoCAD is reachable, call "
        "cad_list_documents. Takes no arguments. Does not touch AutoCAD, drawings, files or the network."
    ),
    input_schema=INPUT_SCHEMA,
    output_schema=OUTPUT_SCHEMA,
    handler=cad_health_check,
    read_only=True,
)
