"""Functional and protocol tests for the MCP server (initialization, discovery, STDIO)."""

from __future__ import annotations

import json
import sys

import pytest
from jsonschema import Draft202012Validator
from mcp import Client, StdioServerParameters

from claude_cad_bridge import config
from claude_cad_bridge.server import build_server
from claude_cad_bridge.tools import health

EXPECTED_TOOLS = [
    "cad_health_check",
    "cad_list_documents",
    "cad_get_document_summary",
    "cad_list_layers",
    "cad_query_entities",
    "cad_get_entity",
]

from conftest import (
    APP_CLIENT_LEGACY_VERSIONS,
    MODERN_ENVELOPE,
    MODERN_PROTOCOL_VERSION,
    PROJECT_ROOT,
    SERVER_COMMAND,
    assert_stdout_is_protocol_only,
)

# --------------------------------------------------------------------------------------
# In-process (official Client <-> Server, no transport)
# --------------------------------------------------------------------------------------
@pytest.mark.anyio
async def test_initialization_succeeds_in_process():
    async with Client(build_server()) as client:
        assert client.server_info is not None
        assert client.server_info.name == config.SERVER_NAME
        assert client.server_info.version == config.SERVER_VERSION
        assert client.protocol_version  # negotiated


@pytest.mark.anyio
async def test_tool_discovery_returns_exactly_the_approved_tools():
    async with Client(build_server()) as client:
        tools = (await client.list_tools()).tools
    assert [t.name for t in tools] == EXPECTED_TOOLS
    tool = tools[0]
    assert tool.input_schema == health.INPUT_SCHEMA
    assert tool.output_schema == health.OUTPUT_SCHEMA
    Draft202012Validator.check_schema(tool.input_schema)
    Draft202012Validator.check_schema(tool.output_schema)


@pytest.mark.anyio
async def test_health_check_call_returns_valid_structured_result():
    async with Client(build_server()) as client:
        result = await client.call_tool("cad_health_check", {})
    assert result.is_error is False
    payload = result.structured_content
    assert list(Draft202012Validator(health.OUTPUT_SCHEMA).iter_errors(payload)) == []
    assert payload["status"] == "ok"
    assert payload["poc_phase"] == "POC-01"
    # The text content block mirrors the structured content (clients that ignore structuredContent).
    assert json.loads(result.content[0].text) == payload


@pytest.mark.anyio
async def test_health_check_without_arguments_key_succeeds():
    async with Client(build_server()) as client:
        result = await client.call_tool("cad_health_check")
    assert result.is_error is False


@pytest.mark.anyio
async def test_only_tools_capability_is_advertised():
    async with Client(build_server()) as client:
        caps = client.server_capabilities
    assert caps.tools is not None
    assert caps.resources is None
    assert caps.prompts is None
    assert caps.logging is None
    assert caps.completions is None


# --------------------------------------------------------------------------------------
# Real STDIO subprocess, official client
# --------------------------------------------------------------------------------------
@pytest.mark.anyio
async def test_official_client_over_real_stdio_subprocess():
    params = StdioServerParameters(command=sys.executable, args=SERVER_COMMAND[1:], cwd=str(PROJECT_ROOT))
    async with Client(params) as client:
        assert client.server_info is not None and client.server_info.name == config.SERVER_NAME
        tools = (await client.list_tools()).tools
        assert [t.name for t in tools] == EXPECTED_TOOLS
        result = await client.call_tool("cad_health_check", {})
        assert result.is_error is False
        assert result.structured_content["service"] == config.SERVER_NAME


# --------------------------------------------------------------------------------------
# Raw STDIO protocol behaviour (handshake era used by current hosts)
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("protocol_version", APP_CLIENT_LEGACY_VERSIONS)
def test_raw_stdio_handshake_discovery_and_call(session, protocol_version):
    init = session.initialize(protocol_version)
    result = init["result"]
    assert result["serverInfo"]["name"] == config.SERVER_NAME
    assert result["serverInfo"]["version"] == config.SERVER_VERSION
    # Whatever revision the server answers with must be one the Claude Desktop client supports.
    assert result["protocolVersion"] in APP_CLIENT_LEGACY_VERSIONS
    assert set(result["capabilities"]) == {"tools"}

    listing = session.request("tools/list")["result"]
    assert [t["name"] for t in listing["tools"]] == EXPECTED_TOOLS

    call = session.call_tool("cad_health_check")["result"]
    assert call["isError"] is False
    assert list(Draft202012Validator(health.OUTPUT_SCHEMA).iter_errors(call["structuredContent"])) == []

    assert session.close() == 0
    assert_stdout_is_protocol_only(session.stdout_lines)


def test_modern_era_discovery_and_call_with_raw_envelope(session):
    """2026-07-28 era (no handshake): the per-request envelope uses the same keys as the app's client."""
    discover = session.request("server/discover", {"_meta": MODERN_ENVELOPE})["result"]
    assert set(discover["capabilities"]) == {"tools"}
    assert MODERN_PROTOCOL_VERSION in discover["supportedVersions"]
    tools = session.request("tools/list", {"_meta": MODERN_ENVELOPE})["result"]["tools"]
    assert [t["name"] for t in tools] == EXPECTED_TOOLS
    ok = session.request("tools/call", {"name": "cad_health_check", "arguments": {}, "_meta": MODERN_ENVELOPE})["result"]
    assert ok["isError"] is False and ok["structuredContent"]["poc_phase"] == "POC-01"
    extra = session.request("tools/call", {"name": "cad_health_check", "arguments": {"x": 1}, "_meta": MODERN_ENVELOPE})
    assert extra["result"]["isError"] is True
    unknown = session.request("tools/call", {"name": "shell", "arguments": {}, "_meta": MODERN_ENVELOPE})
    assert unknown["error"]["code"] == -32602
    assert session.close() == 0
    assert_stdout_is_protocol_only(session.stdout_lines)


def test_initialize_after_discover_on_the_same_connection_is_refused_with_supported_versions(session):
    """Documents SDK behaviour (readiness-report risk): the first request fixes the era for the connection."""
    session.send({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": MODERN_ENVELOPE}})
    session.send(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
        }
    )
    first, second = session.recv(), session.recv()
    assert "result" in first
    assert second["id"] == 2 and second["error"]["code"] == -32022
    assert MODERN_PROTOCOL_VERSION in second["error"]["data"]["supported"]
    assert session.close() == 0


def test_stdout_contains_protocol_messages_only_and_logs_go_to_stderr(session):
    session.initialize()
    session.request("tools/list")
    session.call_tool("cad_health_check")
    session.call_tool("cad_health_check", {"bad": 1})  # provokes a warning log line
    assert session.close() == 0
    assert len(session.stdout_lines) == 4  # initialize, tools/list, 2x tools/call - no extras
    assert_stdout_is_protocol_only(session.stdout_lines)
    assert "starting claude-cad-bridge" in session.stderr_text
    assert "rejected invalid arguments" in session.stderr_text


def test_stray_print_in_a_handler_cannot_corrupt_stdout(make_session):
    """Defence in depth: even a rogue print()/os.write(1) goes to stderr, not the protocol stream."""
    harness = (
        "import os, sys\n"
        "from claude_cad_bridge.tools import health\n"
        "original = health.TOOL.handler\n"
        "def noisy(arguments):\n"
        "    print('STRAY-PRINT-CANARY')\n"
        "    sys.stdout.write('STRAY-WRITE-CANARY\\n'); sys.stdout.flush()\n"
        "    os.write(1, b'STRAY-FD1-CANARY\\n')\n"
        "    return original(arguments)\n"
        "object.__setattr__(health.TOOL, 'handler', noisy)\n"
        "from claude_cad_bridge.server import main\n"
        "sys.exit(main([]))\n"
    )
    s = make_session([sys.executable, "-I", "-c", harness])
    s.initialize()
    reply = s.call_tool("cad_health_check")["result"]
    assert reply["isError"] is False
    assert s.close() == 0
    assert_stdout_is_protocol_only(s.stdout_lines)
    assert "CANARY" not in s.stdout_text
    for canary in ("STRAY-PRINT-CANARY", "STRAY-WRITE-CANARY", "STRAY-FD1-CANARY"):
        assert canary in s.stderr_text, f"{canary} should have been diverted to stderr"


def test_notifications_are_handled_without_responses_or_crashes(session):
    session.initialize()
    session.notify("notifications/does_not_exist")
    session.notify("notifications/cancelled", {"requestId": 424242, "reason": "test"})
    session.notify("notifications/initialized")  # duplicate
    assert session.recv_none(1.5), "notifications must never produce a response"
    ping = session.request("ping")
    assert ping["result"] == {}
    assert session.proc.poll() is None, "server must survive notifications"
    assert session.close() == 0
    assert_stdout_is_protocol_only(session.stdout_lines)


def test_unknown_method_returns_method_not_found(session):
    session.initialize()
    response = session.request("totally/unknown")
    assert response["error"]["code"] == -32601
    assert session.proc.poll() is None


def test_tools_call_with_missing_or_malformed_params_is_rejected(session):
    session.initialize()
    no_name = session.request("tools/call", {})
    assert no_name["error"]["code"] == -32602
    bad_name_type = session.request("tools/call", {"name": 123, "arguments": {}})
    assert bad_name_type["error"]["code"] == -32602
    assert session.proc.poll() is None
    assert session.call_tool("cad_health_check")["result"]["isError"] is False  # still healthy


def test_malformed_input_does_not_kill_the_server(session):
    session.initialize()
    session.send_raw(b"{this is not json\n")
    session.send_raw(b"\n")  # blank line
    session.send_raw(b"[1, 2, 3]\n")  # valid JSON, not a JSON-RPC message
    session.send_raw(b'{"jsonrpc": "1.0", "id": 99, "method": "ping"}\n')  # wrong JSON-RPC version
    ping, extras = session.request_collecting("ping")
    assert ping["result"] == {}, "server must still answer after garbage input"
    # Anything the server said about the garbage must be an error object, never a successful result.
    for extra in extras:
        assert "error" in extra, f"garbage input produced a non-error reply: {extra}"
    assert session.proc.poll() is None
    assert session.close() == 0
    assert_stdout_is_protocol_only(session.stdout_lines)


def test_request_before_initialize_does_not_execute_the_tool(session):
    session.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "cad_health_check", "arguments": {}}})
    response = session.recv()
    assert response.get("id") == 1
    assert "error" in response, f"tool executed before initialization: {response}"


def test_large_payload_is_rejected_safely(session):
    session.initialize()
    huge = {"x": "A" * 500_000}
    reply = session.call_tool("cad_health_check", huge)
    assert reply["result"]["isError"] is True
    assert session.proc.poll() is None
    assert session.call_tool("cad_health_check")["result"]["isError"] is False


def test_clean_shutdown_when_stdin_closes(session):
    session.initialize()
    assert session.close() == 0
    assert "stdin closed; server stopped" in session.stderr_text


def test_process_terminates_on_request(session):
    session.initialize()
    session.proc.terminate()
    code = session.proc.wait(timeout=15)
    assert code is not None
    assert session.proc.poll() is not None


def test_version_flag_and_unknown_cli_options(make_session):
    ok = make_session([sys.executable, "-I", "-m", "claude_cad_bridge.server", "--version"])
    assert ok.close() == 0
    assert ok.stdout_text.strip() == f"{config.SERVER_NAME} {config.SERVER_VERSION}"

    for extra in (["--transport", "streamable-http", "--port", "8000"], ["--host", "0.0.0.0"], ["--anything"]):
        bad = make_session([sys.executable, "-I", "-m", "claude_cad_bridge.server", *extra])
        assert bad.close() == 2, extra  # argparse usage error
        assert bad.stdout_text == ""
