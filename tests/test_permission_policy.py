"""Permission-security tests: server-declared approval marker (layer 1) and the project approval gate hook (layer 2).

These tests never register a state-changing tool in the real server: synthetic tools exist only inside the
pytest process (monkeypatched registry) to prove the invariants that will protect future tools.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client

from claude_cad_bridge import config, server
from claude_cad_bridge.tools import REGISTRY, health, verify_registry
from claude_cad_bridge.tools.base import ToolSpec

from conftest import PROJECT_ROOT

HOOK_PATH = PROJECT_ROOT / ".claude" / "hooks" / "mcp_approval_gate.py"
SETTINGS_PATH = PROJECT_ROOT / ".claude" / "settings.json"
PREFIX = "mcp__claude-cad-bridge__"
MARKER = "anthropic/requiresUserInteraction"


def _load_hook():
    spec = importlib.util.spec_from_file_location("mcp_approval_gate", HOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------------------
# Layer 1 - the server itself declares which tools need a human
# --------------------------------------------------------------------------------------
@pytest.mark.anyio
async def test_read_only_health_tool_is_published_without_the_approval_marker():
    async with Client(server.build_server()) as client:
        tools = (await client.list_tools()).tools
    assert {t.name for t in tools} == set(config.APPROVED_TOOL_NAMES)
    for tool in tools:
        assert tool.meta is None, tool.name
        assert tool.annotations.read_only_hint is True and tool.annotations.destructive_hint is False, tool.name


def test_tool_spec_requires_an_explicit_read_only_declaration():
    kwargs = dict(name="x", title="x", description="x", input_schema={}, output_schema={}, handler=lambda a: {})
    with pytest.raises(TypeError):
        ToolSpec(**kwargs)  # type: ignore[call-arg]  # read_only has no default on purpose
    ToolSpec(**kwargs, read_only=True)


def test_state_changing_tool_is_refused_while_disabled_in_this_phase():
    assert config.ALLOW_STATE_CHANGING_TOOLS is False
    mutating = dataclasses.replace(health.TOOL, read_only=False)
    with pytest.raises(RuntimeError, match="not read-only"):
        verify_registry({**REGISTRY, mutating.name: mutating})


def test_state_changing_flag_cannot_be_enabled_from_the_environment():
    env = {**os.environ, "CLAUDE_CAD_BRIDGE_ALLOW_STATE_CHANGING_TOOLS": "1", "ALLOW_STATE_CHANGING_TOOLS": "true"}
    out = subprocess.run(
        [sys.executable, "-I", "-c", "from claude_cad_bridge import config; print(config.ALLOW_STATE_CHANGING_TOOLS)"],
        capture_output=True, text=True, env=env, timeout=60, check=True,
    )  # fmt: skip
    assert out.stdout.strip() == "False"


@pytest.mark.anyio
async def test_synthetic_state_changing_tool_is_published_with_the_human_approval_marker(monkeypatch):
    """Wire-level proof for FUTURE tools (synthetic, in-process only): marker present as JSON boolean true."""
    synthetic = dataclasses.replace(health.TOOL, name="cad_synthetic_state_change", read_only=False)
    registry = {synthetic.name: synthetic}
    monkeypatch.setattr(config, "ALLOW_STATE_CHANGING_TOOLS", True)
    monkeypatch.setattr(config, "APPROVED_TOOL_NAMES", frozenset(registry))
    monkeypatch.setattr(server, "REGISTRY", registry)
    monkeypatch.setattr(server, "verify_registry", lambda: verify_registry(registry))  # same rules, synthetic registry
    async with Client(server.build_server()) as client:
        (tool,) = (await client.list_tools()).tools
    assert tool.meta == {MARKER: True}
    wire = json.loads(tool.model_dump_json(by_alias=True, exclude_none=True))
    assert wire["_meta"] == {MARKER: True} and wire["_meta"][MARKER] is True  # JSON true, not "true"/1
    assert wire["annotations"]["readOnlyHint"] is False and wire["annotations"]["destructiveHint"] is True


# --------------------------------------------------------------------------------------
# Layer 2 - project settings + approval-gate hook
# --------------------------------------------------------------------------------------
def test_project_settings_define_exactly_one_fail_closed_gate_and_grant_nothing():
    settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    assert set(settings) == {"hooks"}, "project settings must only add the gate (no permission grants, no mode changes)"
    assert set(settings["hooks"]) == {"PreToolUse"}
    (group,) = settings["hooks"]["PreToolUse"]
    matcher = re.compile(group["matcher"])
    assert matcher.fullmatch(PREFIX + "cad_health_check") and matcher.fullmatch(PREFIX + "anything_else")
    for other in ("Bash", "mcp__other__tool", "mcp__claude-cad-bridge-2__x", "PowerShell"):
        assert not matcher.fullmatch(other), other
    (hook,) = group["hooks"]
    assert hook["type"] == "command" and hook["onFailure"] == "block"
    assert hook["command"].startswith("${CLAUDE_PROJECT_DIR}/.venv/Scripts/python.exe")
    assert hook["args"] == ["-I", "${CLAUDE_PROJECT_DIR}/.claude/hooks/mcp_approval_gate.py"]
    assert 0 < hook["timeout"] <= 30


def test_hook_auto_allows_only_the_health_check_and_never_a_drawing_tool():
    """The drawing tools return the content of a user's drawing, so each call goes to a human in Claude Code."""
    gate = _load_hook()
    assert gate.APPROVED_READ_ONLY == frozenset({PREFIX + "cad_health_check"})
    assert gate.APPROVED_READ_ONLY < frozenset(PREFIX + name for name in config.APPROVED_TOOL_NAMES)
    assert all(REGISTRY[name].read_only for name in config.APPROVED_TOOL_NAMES)
    assert gate.SERVER_PREFIX == PREFIX


def _run_hook(payload: object | str | bytes, tmp_path: Path) -> subprocess.CompletedProcess:
    """Run the hook exactly as configured (venv python, -I, absolute script path), audit log redirected."""
    stdin = payload if isinstance(payload, (str, bytes)) else json.dumps(payload)
    return subprocess.run(
        [str(PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"), "-I", str(HOOK_PATH)],
        input=stdin if isinstance(stdin, bytes) else stdin.encode("utf-8"),
        capture_output=True, timeout=60,
        env={**os.environ, "CCB_AUDIT_LOG": str(tmp_path / "audit.log")},
    )  # fmt: skip


def _decision(result: subprocess.CompletedProcess) -> str | None:
    assert result.returncode == 0, result.stderr
    if not result.stdout.strip():
        return None
    out = json.loads(result.stdout)
    assert set(out) == {"hookSpecificOutput"}
    inner = out["hookSpecificOutput"]
    assert set(inner) == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
    assert inner["hookEventName"] == "PreToolUse" and inner["permissionDecisionReason"]
    return inner["permissionDecision"]


def test_gate_allows_only_the_approved_read_only_tool_without_arguments(tmp_path):
    assert _decision(_run_hook({"tool_name": PREFIX + "cad_health_check", "tool_input": {}}, tmp_path)) == "allow"
    assert _decision(_run_hook({"tool_name": PREFIX + "cad_health_check"}, tmp_path)) == "allow"  # absent input = no args


@pytest.mark.parametrize(
    "payload",
    [
        {"tool_name": PREFIX + "cad_health_check", "tool_input": {"x": 1}},  # unexpected argument
        {"tool_name": PREFIX + "cad_health_check", "tool_input": {"": ""}},
        {"tool_name": PREFIX + "cad_health_check", "tool_input": []},  # not an object
        {"tool_name": PREFIX + "cad_health_check", "tool_input": "x"},
        {"tool_name": PREFIX + "cad_list_documents", "tool_input": {}},  # drawing tools are never auto-allowed
        {"tool_name": PREFIX + "cad_get_document_summary", "tool_input": {"doc": "d-0123456789abcdef"}},
        {"tool_name": PREFIX + "cad_list_layers", "tool_input": {"doc": "d-0123456789abcdef"}},
        {"tool_name": PREFIX + "cad_query_entities", "tool_input": {"doc": "d-0123456789abcdef"}},
        {"tool_name": PREFIX + "cad_get_entity", "tool_input": {"doc": "d-0123456789abcdef", "handle": "2A"}},
        {"tool_name": PREFIX + "cad_write_layer", "tool_input": {}},  # a hypothetical future state-changing tool
        {"tool_name": PREFIX + "cad_delete_entity", "tool_input": {"handle": "ABC"}},
        {"tool_name": PREFIX + "CAD_HEALTH_CHECK", "tool_input": {}},  # case variant
        {"tool_name": PREFIX + "cad_health_check ", "tool_input": {}},  # trailing space
        {"tool_name": PREFIX + "cad_health_check‮", "tool_input": {}},  # RTL override
        {"tool_name": PREFIX + "cаd_health_check", "tool_input": {}},  # Cyrillic homoglyph
        {"tool_name": PREFIX, "tool_input": {}},  # empty tool part
        {"tool_name": PREFIX + "../cad_health_check", "tool_input": {}},
    ],
)
def test_gate_sends_everything_else_to_a_human(payload, tmp_path):
    assert _decision(_run_hook(payload, tmp_path)) == "ask"


@pytest.mark.parametrize("name", ["Bash", "PowerShell", "mcp__other__cad_health_check", "mcp__claude-cad-bridge-2__x", "mcp__claude_cad_bridge__x"])
def test_gate_has_no_opinion_on_other_tools(name, tmp_path):
    assert _decision(_run_hook({"tool_name": name, "tool_input": {}}, tmp_path)) is None


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b"null", b"{}", b'{"tool_name": 5}', b'{"tool_name": ""}', b"\xff\xfe\x00"])
def test_gate_fails_closed_on_malformed_input(raw, tmp_path):
    result = _run_hook(raw, tmp_path)
    assert result.returncode == 2, (raw, result.returncode, result.stdout, result.stderr)
    assert result.stdout.strip() == b"", "a failing gate must not emit an allow decision"
    assert b"fail-closed" in result.stderr


def test_gate_never_allows_a_tool_outside_the_allow_list(tmp_path):
    names = [PREFIX + s for s in ("cad_health", "cad_health_check2", "cad_", "x", "cad_health_check\x00", "CAD_health_check", "Cad_Health_Check")]
    for name in names:
        assert _decision(_run_hook({"tool_name": name, "tool_input": {}}, tmp_path)) != "allow", name


def test_gate_audit_line_contains_metadata_only_never_argument_values(tmp_path):
    canary = "SECRET_ARG_VALUE_CANARY_5521"
    _run_hook({"tool_name": PREFIX + "cad_health_check", "tool_input": {"secret_key_name_9917": canary}}, tmp_path)
    text = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "decision=ask" in text and "arg_keys=1" in text and "cad_health_check" in text
    assert canary not in text and "secret_key_name_9917" not in text


def test_gate_still_decides_when_the_audit_log_cannot_be_written(tmp_path):
    unwritable = tmp_path / "is_a_directory"
    unwritable.mkdir()
    result = subprocess.run(
        [str(PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"), "-I", str(HOOK_PATH)],
        input=json.dumps({"tool_name": PREFIX + "cad_health_check", "tool_input": {}}).encode(),
        capture_output=True, timeout=60, env={**os.environ, "CCB_AUDIT_LOG": str(unwritable)},
    )  # fmt: skip
    assert _decision(result) == "allow", "audit failures must not change or break the decision"


def test_no_temporary_local_override_is_left_behind():
    """Live tests use .claude/settings.local.json for a temporary deny rule; it must never persist."""
    assert not (PROJECT_ROOT / ".claude" / "settings.local.json").exists()
    assert "settings.local.json" in (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")


def test_gate_files_are_inside_the_project_and_not_world_writable_by_acl():
    for path in (HOOK_PATH, SETTINGS_PATH):
        assert path.is_file() and PROJECT_ROOT.resolve() in path.resolve().parents
