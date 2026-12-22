"""Explicit tool registry: the health check and the five read-only drawing tools.

The registry is a read-only mapping built from an explicit list. There is no
dynamic discovery, no plugin loading and no name-based attribute lookup.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from claude_cad_bridge import config
from claude_cad_bridge.tools import autocad, health
from claude_cad_bridge.tools.base import ToolSpec, assert_strict_input_schema

_APPROVED_TOOLS: tuple[ToolSpec, ...] = (health.TOOL, *autocad.TOOLS)

REGISTRY: Mapping[str, ToolSpec] = MappingProxyType({tool.name: tool for tool in _APPROVED_TOOLS})


def verify_registry(registry: Mapping[str, ToolSpec] = REGISTRY) -> None:
    """Fail closed if the tool surface differs from the approved allow-list.

    Called at server start-up. Raises ``RuntimeError`` / ``ValueError`` on any drift.
    """
    registered = frozenset(registry)
    if registered != config.APPROVED_TOOL_NAMES:
        extra = sorted(registered - config.APPROVED_TOOL_NAMES)
        missing = sorted(config.APPROVED_TOOL_NAMES - registered)
        raise RuntimeError(f"tool registry differs from the approved allow-list (extra={extra}, missing={missing})")
    for name, tool in registry.items():
        if tool.name != name:
            raise RuntimeError(f"registry key {name!r} does not match tool name {tool.name!r}")
        assert_strict_input_schema(tool.input_schema)
        if not tool.read_only and not config.ALLOW_STATE_CHANGING_TOOLS:
            raise RuntimeError(
                f"tool {name!r} is not read-only but state-changing tools are not enabled in this phase "
                "(config.ALLOW_STATE_CHANGING_TOOLS is False)"
            )


__all__ = ["REGISTRY", "ToolSpec", "verify_registry"]
