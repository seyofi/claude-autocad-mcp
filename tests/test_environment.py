"""Environment tests: project-local venv, pinned dependencies, PowerShell launch, no elevation."""

from __future__ import annotations

import importlib.metadata as metadata
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from conftest import PROJECT_ROOT, assert_stdout_is_protocol_only

VENV_DIR = PROJECT_ROOT / ".venv"
POWERSHELL = shutil.which("powershell")


def _pyproject() -> dict:
    with open(PROJECT_ROOT / "pyproject.toml", "rb") as handle:
        return tomllib.load(handle)


def test_tests_run_inside_the_project_local_virtualenv():
    assert sys.prefix != sys.base_prefix, "not running in a virtual environment"
    assert Path(sys.prefix).resolve() == VENV_DIR.resolve()
    assert Path(sys.executable).resolve().is_relative_to(VENV_DIR.resolve())


def test_suite_runs_without_administrator_privileges():
    if sys.platform != "win32":
        pytest.skip("Windows-only check")
    import ctypes

    assert ctypes.windll.shell32.IsUserAnAdmin() == 0, "test suite must not require (or run with) elevation"


def test_official_mcp_sdk_is_installed_in_the_venv_at_the_pinned_version():
    dist = metadata.distribution("mcp")
    assert dist.version == "2.3.0"
    assert any("modelcontextprotocol/python-sdk" in url for url in dist.metadata.get_all("Project-URL") or [])
    assert VENV_DIR.resolve() in Path(str(dist.locate_file(""))).resolve().parents


def test_all_direct_dependencies_are_exactly_pinned():
    project = _pyproject()["project"]
    specs = list(project["dependencies"]) + list(project["optional-dependencies"]["dev"])
    assert specs
    for spec in specs:
        assert re.fullmatch(r"[A-Za-z0-9_.\-]+==[0-9][A-Za-z0-9_.\-]*", spec), f"not pinned with ==: {spec}"
    for spec in specs:
        name, _, version = spec.partition("==")
        assert metadata.version(name) == version, f"installed {name} differs from pin {version}"


def test_lock_file_records_the_installed_versions():
    lock = (PROJECT_ROOT / "requirements-lock.txt").read_text(encoding="ascii").splitlines()
    pins = {}
    for line in lock:
        if line and not line.startswith("#"):
            name, _, version = line.partition("==")
            pins[name.lower().replace("_", "-")] = version
    for required in ("mcp", "mcp-types", "anyio", "jsonschema", "pydantic", "pytest"):
        assert required in pins, f"{required} missing from requirements-lock.txt"
        assert metadata.version(required) == pins[required]


def test_dependencies_are_consistent():
    result = subprocess.run([sys.executable, "-m", "pip", "check"], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


def test_server_starts_with_the_direct_launch_command_and_a_minimal_environment(make_session):
    """The exact command proposed for Claude Desktop: venv python.exe, absolute path, near-empty environment."""
    venv_python = str(VENV_DIR / "Scripts" / "python.exe")
    s = make_session([venv_python, "-I", "-m", "claude_cad_bridge.server"], minimal_env=True)
    s.initialize()
    reply = s.call_tool("cad_health_check")["result"]
    assert reply["isError"] is False
    assert reply["structuredContent"]["autocad_connected"] is False
    assert s.close() == 0
    assert_stdout_is_protocol_only(s.stdout_lines)


@pytest.mark.skipif(POWERSHELL is None, reason="Windows PowerShell not available")
def test_server_launches_through_project_local_powershell_script(make_session):
    s = make_session([POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(PROJECT_ROOT / "scripts" / "run.ps1")])
    init = s.initialize()
    assert init["result"]["serverInfo"]["name"] == "claude-cad-bridge"
    reply = s.call_tool("cad_health_check")["result"]
    assert reply["isError"] is False
    assert reply["structuredContent"]["poc_phase"] == "POC-01"
    assert s.close() == 0
    assert_stdout_is_protocol_only(s.stdout_lines)  # the wrapper must add nothing to stdout
    assert "starting claude-cad-bridge" in s.stderr_text


@pytest.mark.skipif(POWERSHELL is None, reason="Windows PowerShell not available")
def test_run_script_forwards_args_and_rejects_unknown_options(make_session):
    s = make_session([POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(PROJECT_ROOT / "scripts" / "run.ps1"), "--port", "8000"])
    assert s.close() == 2
    assert s.stdout_text.strip() == ""


@pytest.mark.skipif(POWERSHELL is None, reason="Windows PowerShell not available")
def test_setup_script_check_only_passes():
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(PROJECT_ROOT / "scripts" / "setup.ps1"), "-CheckOnly"],
        capture_output=True, text=True, timeout=180,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Environment OK" in result.stdout


def test_required_project_files_exist():
    required = [
        "README.md", "SECURITY.md", "CHANGELOG.md", "pyproject.toml", ".gitignore",
        "src/claude_cad_bridge/__init__.py", "src/claude_cad_bridge/server.py", "src/claude_cad_bridge/config.py",
        "src/claude_cad_bridge/tools/__init__.py", "src/claude_cad_bridge/tools/health.py",
        "tests/test_server.py", "tests/test_health.py", "tests/test_security.py",
        "scripts/setup.ps1", "scripts/run.ps1", "scripts/test.ps1",
        "docs/ARCHITECTURE.md", "docs/THREAT_MODEL.md", "docs/MCP_PROTOCOL.md", "docs/POC_ACCEPTANCE.md",
        ".claude/settings.json", ".claude/hooks/mcp_approval_gate.py", "tests/test_permission_policy.py",
        "tests/test_supply_chain.py", "requirements-hashed.txt", "requirements-build.txt", "requirements-build-hashed.txt",
        "scripts/supply_chain/make_hashed_lock.py", "scripts/supply_chain/verify_environment.py", "scripts/supply_chain/audit.ps1",
        "scripts/supply_chain/dependency_tree.py", "scripts/supply_chain/summarize_audit.py",
        "scripts/supply_chain/requirements-audit.txt", "scripts/supply_chain/requirements-audit-hashed.txt",
        "docs/AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md", "docs/AUTOCAD_CONNECTOR_THREAT_MODEL.md",
        "docs/AUTOCAD_CONNECTOR_PROTOCOL.md", "docs/AUTOCAD_READ_ONLY_ACCEPTANCE.md", "docs/ROLLBACK_AND_RECOVERY.md",
        "docs/audit/rollback-drill-20261130.txt", "tests/test_docs_consistency.py",
        "docs/PERMISSION_POLICY.md", "docs/SUPPLY_CHAIN.md", "docs/audit/dependency-tree.txt",
    ]  # fmt: skip
    missing = [name for name in required if not (PROJECT_ROOT / name).is_file()]
    assert missing == []
    assert (PROJECT_ROOT / "logs").is_dir()
