"""Claude CAD Bridge - POC-01 MCP server (STDIO transport only).

Built on the official MCP Python SDK (``mcp``), using its low-level ``Server`` so
that the tool surface is fully explicit:

* only ``tools/list`` and ``tools/call`` (plus the SDK's built-in ``ping`` and
  ``server/discover``) are registered - no resources, prompts, completions or
  logging methods exist, so the server advertises only the ``tools`` capability;
* a fixed set of read-only tools (the health check and five drawing tools), resolved
  by exact-match dictionary lookup;
* raw call arguments are validated against a *closed* JSON Schema before the
  handler runs (the SDK's convenience layer would silently drop unknown arguments);
* no shell and no network listener; drawings are reached only through the AutoCAD
  plug-in over an authenticated local named pipe (``autocad_client``), read-only.

Standard output carries MCP protocol messages only. While serving, the SDK's
``stdio_server`` additionally redirects file descriptor 1 to stderr so a stray
``print()`` cannot corrupt the protocol stream; all diagnostics go to stderr.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence

import anyio
from mcp import types
from mcp.server import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import MCPError

from claude_cad_bridge import config
from claude_cad_bridge.tools import REGISTRY, verify_registry
from claude_cad_bridge.tools.base import ToolArgumentError, ToolSpec, ToolUserError, validate_arguments, validate_result

logger = logging.getLogger("claude_cad_bridge.server")


def _to_mcp_tool(spec: ToolSpec) -> types.Tool:
    """Publish a tool. A state-changing tool is ALWAYS published with the human-approval marker.

    The marker (``_meta["anthropic/requiresUserInteraction"] = true``) makes Claude Code prompt a human
    on every call in every permission mode; read-only tools carry no marker.
    """
    extra: dict[str, object] = {}
    if spec.read_only:
        annotations = types.ToolAnnotations(
            title=spec.title,
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    else:
        annotations = types.ToolAnnotations(
            title=spec.title,
            read_only_hint=False,
            destructive_hint=True,  # conservative default for anything that can change state
            idempotent_hint=False,
            open_world_hint=False,
        )
        extra["_meta"] = {config.REQUIRES_USER_INTERACTION_META_KEY: True}
    return types.Tool(
        name=spec.name,
        title=spec.title,
        description=spec.description,
        input_schema=dict(spec.input_schema),
        output_schema=dict(spec.output_schema),
        annotations=annotations,
        **extra,
    )


def _error_result(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=True)


async def _list_tools(
    ctx: ServerRequestContext, params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=[_to_mcp_tool(spec) for spec in REGISTRY.values()])


async def _call_tool(ctx: ServerRequestContext, params: types.CallToolRequestParams) -> types.CallToolResult:
    # Exact-match lookup in a read-only mapping. No getattr/import/eval by name.
    spec = REGISTRY.get(params.name)
    if spec is None:
        # Never log the caller-supplied name itself (log-injection / secret hygiene); length only.
        logger.warning("rejected call to unknown tool (name length=%d)", len(params.name))
        raise MCPError(types.INVALID_PARAMS, "Unknown tool")

    try:
        validate_arguments(spec, params.arguments)
    except ToolArgumentError as exc:
        logger.warning("rejected invalid arguments for tool %s", spec.name)
        return _error_result(str(exc))

    try:
        # In a worker thread: a drawing tool can wait seconds for AutoCAD, and the protocol loop must keep answering.
        result = await anyio.to_thread.run_sync(spec.handler, params.arguments or {})
        validate_result(spec, result)
    except ToolUserError as exc:
        logger.info("tool %s did not complete (expected condition)", spec.name)
        return _error_result(str(exc))
    except Exception:  # noqa: BLE001 - fail closed; details stay on the server (stderr)
        logger.exception("tool %s failed", spec.name)
        return _error_result(f"Internal error while executing tool '{spec.name}'.")

    logger.info("tool %s executed", spec.name)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(result, sort_keys=True))],
        structured_content=result,
    )


def build_server() -> Server:
    """Create the MCP server with the approved tool surface (fails closed on drift)."""
    verify_registry()
    return Server(
        config.SERVER_NAME,
        version=config.SERVER_VERSION,
        title=config.SERVER_TITLE,
        instructions=config.SERVER_INSTRUCTIONS,
        on_list_tools=_list_tools,
        on_call_tool=_call_tool,
    )


async def serve() -> None:
    """Serve one MCP session over this process's stdin/stdout until stdin closes."""
    server = build_server()
    logger.info("starting %s %s (%s) on stdio", config.SERVER_NAME, config.SERVER_VERSION, config.POC_PHASE)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
    logger.info("stdin closed; server stopped")


def main(argv: Sequence[str] | None = None) -> int:
    """Console entry point. Accepts no options other than ``--version``."""
    parser = argparse.ArgumentParser(
        prog="claude-cad-bridge",
        description="Claude CAD Bridge POC-01 MCP server. Speaks MCP over stdio; takes no other options.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"{config.SERVER_NAME} {config.SERVER_VERSION}")
    parser.parse_args(argv)

    config.configure_logging()
    try:
        anyio.run(serve)
    except KeyboardInterrupt:
        logger.info("interrupted; shutting down")
        return 130
    except Exception:  # noqa: BLE001
        logger.exception("server terminated with an unexpected error")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
