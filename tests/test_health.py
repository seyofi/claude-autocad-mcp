"""Unit tests for the ``cad_health_check`` tool (no MCP transport involved)."""

from __future__ import annotations

import tomllib
from datetime import datetime, timedelta, timezone

import pytest
from jsonschema import Draft202012Validator

import claude_cad_bridge
from claude_cad_bridge import config
from claude_cad_bridge.tools import health
from claude_cad_bridge.tools.base import ToolArgumentError, validate_arguments, validate_result

from conftest import PROJECT_ROOT

EXPECTED_KEYS = {
    "status",
    "service",
    "version",
    "timestamp",
    "autocad_connected",
    "drawing_access_enabled",
    "drawing_write_access_enabled",
    "poc_phase",
}


def test_handler_returns_exact_expected_keys():
    result = health.cad_health_check({})
    assert set(result) == EXPECTED_KEYS


def test_result_validates_against_output_schema():
    result = health.cad_health_check({})
    Draft202012Validator.check_schema(health.OUTPUT_SCHEMA)
    assert list(Draft202012Validator(health.OUTPUT_SCHEMA).iter_errors(result)) == []
    validate_result(health.TOOL, result)  # must not raise


def test_status_identity_and_phase():
    result = health.cad_health_check({})
    assert result["status"] == "ok"
    assert result["service"] == "claude-cad-bridge"
    assert result["poc_phase"] == "POC-01"


def test_capability_flags_are_read_yes_write_no():
    result = health.cad_health_check({})
    assert result["drawing_access_enabled"] is True
    assert result["drawing_write_access_enabled"] is False
    assert result["autocad_connected"] is False  # no standing connection is ever held


def test_timestamp_is_recent_utc_iso8601():
    before = datetime.now(timezone.utc).replace(microsecond=0)
    result = health.cad_health_check({})
    after = datetime.now(timezone.utc)
    stamp = datetime.strptime(result["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before - timedelta(seconds=1) <= stamp <= after + timedelta(seconds=1)


def test_version_matches_package_and_pyproject():
    with open(PROJECT_ROOT / "pyproject.toml", "rb") as handle:
        pyproject = tomllib.load(handle)
    assert health.cad_health_check({})["version"] == claude_cad_bridge.__version__ == pyproject["project"]["version"]


def test_output_schema_is_closed_and_pins_the_flags():
    schema = health.OUTPUT_SCHEMA
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == EXPECTED_KEYS
    for key in ("autocad_connected", "drawing_write_access_enabled"):
        assert schema["properties"][key] == {"type": "boolean", "const": False}
    assert schema["properties"]["drawing_access_enabled"] == {"type": "boolean", "const": True}


def test_result_with_extra_or_true_flag_fails_output_validation():
    good = health.cad_health_check({})
    with pytest.raises(Exception):
        validate_result(health.TOOL, {**good, "extra": 1})
    with pytest.raises(Exception):
        validate_result(health.TOOL, {**good, "drawing_write_access_enabled": True})


def test_input_schema_is_closed_and_empty():
    assert health.INPUT_SCHEMA == {"type": "object", "properties": {}, "additionalProperties": False}
    validate_arguments(health.TOOL, None)
    validate_arguments(health.TOOL, {})
    with pytest.raises(ToolArgumentError):
        validate_arguments(health.TOOL, {"anything": 1})


def test_capability_constants():
    assert config.AUTOCAD_CONNECTED is False
    assert config.DRAWING_ACCESS_ENABLED is True
    assert config.DRAWING_WRITE_ACCESS_ENABLED is False
