"""Security tests: closed tool surface, strict arguments, no exec/FS/DWG/network, log hygiene."""

from __future__ import annotations

import ast
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client, MCPError

from claude_cad_bridge import config
from claude_cad_bridge.server import build_server
from claude_cad_bridge.tools import REGISTRY, health, verify_registry
from claude_cad_bridge.tools.base import ToolSpec, assert_strict_input_schema

from conftest import PACKAGE_DIR, PROJECT_ROOT, assert_stdout_is_protocol_only

# --------------------------------------------------------------------------------------
# Tool surface
# --------------------------------------------------------------------------------------


def test_registry_is_exactly_the_approved_allow_list():
    expected = {"cad_health_check", "cad_list_documents", "cad_get_document_summary", "cad_list_layers", "cad_query_entities", "cad_get_entity"}
    assert set(REGISTRY) == expected == set(config.APPROVED_TOOL_NAMES)
    verify_registry()  # must not raise


def test_registry_is_read_only():
    with pytest.raises(TypeError):
        REGISTRY["evil"] = health.TOOL  # type: ignore[index]


def test_verify_registry_fails_closed_on_drift():
    rogue = ToolSpec(
        name="run_command",
        title="x",
        description="x",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        output_schema={"type": "object"},
        handler=lambda a: {},
        read_only=True,
    )
    with pytest.raises(RuntimeError):
        verify_registry({**REGISTRY, "run_command": rogue})
    with pytest.raises(RuntimeError):
        verify_registry({})


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "properties": {}},  # open schema
        {"type": "object", "properties": {}, "additionalProperties": True},
        {"type": "object", "properties": {"path": {"type": "string"}}, "additionalProperties": {}},
        {"type": "array"},
    ],
)
def test_open_input_schemas_are_refused(schema):
    with pytest.raises(ValueError):
        assert_strict_input_schema(schema)


@pytest.mark.anyio
async def test_published_schemas_are_closed_and_every_tool_is_annotated_read_only():
    async with Client(build_server()) as client:
        tools = (await client.list_tools()).tools
    assert len(tools) == 6
    for tool in tools:
        assert tool.input_schema["additionalProperties"] is False, tool.name
        assert tool.output_schema["additionalProperties"] is False, tool.name
        assert tool.annotations.read_only_hint is True, tool.name
        assert tool.annotations.destructive_hint is False, tool.name
        assert tool.annotations.open_world_hint is False, tool.name
    assert tools[0].name == "cad_health_check" and tools[0].input_schema["properties"] == {}


# --------------------------------------------------------------------------------------
# Unknown tools / unexpected arguments are rejected and the handler never runs
# --------------------------------------------------------------------------------------
@pytest.fixture
def handler_calls():
    """Record every real handler invocation (ToolSpec is a frozen dataclass, hence object.__setattr__)."""
    calls: list[object] = []
    original = health.TOOL.handler

    def counting(arguments):
        calls.append(arguments)
        return original(arguments)

    object.__setattr__(health.TOOL, "handler", counting)
    try:
        yield calls
    finally:
        object.__setattr__(health.TOOL, "handler", original)


UNKNOWN_TOOL_NAMES = [
    "shell",
    "exec",
    "run_command",
    "execute_shell",
    "read_file",
    "list_directory",
    "open_dwg",
    "autocad_command",
    "send_command",
    "CAD_HEALTH_CHECK",
    "Cad_Health_Check",
    " cad_health_check",
    "cad_health_check ",
    "cad_health_check\n",
    "cad_health_check\x00",
    "\x00",
    "cad_health_check‮",  # right-to-left override
    "cad​health_check",  # zero-width space
    "cаd_health_check",  # Cyrillic 'a' homoglyph
    "cad_health_check;calc",
    "cad_health_check && calc",
    "../cad_health_check",
    "cad_health_check/../shell",
    "__import__('os').system('calc')",
    "",
    "a" * 10_000,
]


@pytest.mark.anyio
@pytest.mark.parametrize("name", UNKNOWN_TOOL_NAMES)
async def test_unknown_tool_names_are_rejected(name, handler_calls):
    async with Client(build_server()) as client:
        with pytest.raises(MCPError) as excinfo:
            await client.call_tool(name, {})
    assert excinfo.value.code == -32602
    assert handler_calls == [], "handler must not run for an unknown tool"


UNEXPECTED_ARGUMENTS = [
    {"x": 1},
    {"command": "calc.exe"},
    {"cmd": "dir C:\\"},
    {"path": "C:\\Windows\\win.ini"},
    {"filename": "drawing.dwg"},
    {"autocad_command": "_QSAVE"},
    {"__proto__": {"polluted": True}},
    {"a": {"b": {"c": [1, 2, 3]}}},
    {"": ""},
    {"drawing_write_access_enabled": True},
    {"autocad_connected": True},
]


@pytest.mark.anyio
@pytest.mark.parametrize("arguments", UNEXPECTED_ARGUMENTS)
async def test_unexpected_arguments_are_rejected(arguments, handler_calls):
    async with Client(build_server()) as client:
        result = await client.call_tool("cad_health_check", arguments)
    assert result.is_error is True
    assert result.structured_content is None
    assert handler_calls == [], "handler must not run when arguments are invalid"
    message = result.content[0].text
    for value in re.findall(r"[A-Za-z0-9_.\\:]{4,}", " ".join(map(str, arguments.values()))):
        assert value not in message, "error message must not echo caller-supplied values"
    for key in arguments:
        if len(key) >= 5:
            assert key not in message, "error message must not echo caller-supplied argument names"


@pytest.mark.parametrize("bad_arguments", [[], ["x"], "text", 5, True, 1.5])
def test_non_object_arguments_are_rejected_on_the_wire(session, bad_arguments):
    session.initialize()
    reply = session.call_tool("cad_health_check", bad_arguments)
    rejected = "error" in reply or reply["result"].get("isError") is True
    assert rejected, f"non-object arguments were accepted: {reply}"
    assert session.proc.poll() is None


def test_health_tool_has_no_filesystem_side_effects(tmp_path):
    def snapshot() -> dict[str, tuple[int, int]]:
        skip = {".venv", "__pycache__", ".pytest_cache"}
        out: dict[str, tuple[int, int]] = {}
        for path in PROJECT_ROOT.rglob("*"):
            if any(part in skip or part.endswith(".egg-info") for part in path.relative_to(PROJECT_ROOT).parts):
                continue
            if path.is_file():
                stat = path.stat()
                out[str(path)] = (stat.st_size, stat.st_mtime_ns)
        return out

    before = snapshot()
    for _ in range(5):
        health.cad_health_check({})
    assert snapshot() == before


# --------------------------------------------------------------------------------------
# Only the tools capability exists; no resources/prompts/logging/completions/sampling
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "method,params",
    [
        ("resources/list", None),
        ("resources/templates/list", None),
        ("resources/read", {"uri": "file:///C:/Windows/win.ini"}),
        ("resources/subscribe", {"uri": "file:///C:/x"}),
        ("prompts/list", None),
        ("prompts/get", {"name": "x"}),
        ("completion/complete", {"ref": {"type": "ref/prompt", "name": "x"}, "argument": {"name": "a", "value": "b"}}),
        ("logging/setLevel", {"level": "debug"}),
        ("sampling/createMessage", {}),
        ("roots/list", None),
        ("elicitation/create", {}),
        ("tasks/list", None),
    ],
)
def test_non_tool_methods_do_not_exist(session, method, params):
    session.initialize()
    reply = session.request(method, params)
    assert "error" in reply and "result" not in reply, reply
    assert reply["error"]["code"] in (-32601, -32602)


# --------------------------------------------------------------------------------------
# Static source analysis: no shell / FS / network / DWG / dynamic-code capability in our code
# --------------------------------------------------------------------------------------
ALLOWED_TOP_LEVEL_IMPORTS = {
    "__future__",
    "argparse",
    "collections",
    "dataclasses",
    "datetime",
    "json",
    "logging",
    "pathlib",
    "sys",
    "types",
    "typing",
    "anyio",
    "jsonschema",
    "mcp",
    "claude_cad_bridge",
}
# G1A (owner-authorised, protocol-only): the ipc_protocol subpackage may additionally import these PURE-COMPUTATION stdlib modules
# (hashing, MAC, base64, regular expressions, struct packing, a CSPRNG and math). Every other rule of this guard, including the
# forbidden calls and the ban on socket/subprocess/os/ctypes/..., still applies to it, and no other file gets the allowance.
PROTOCOL_PACKAGE_EXTRA_IMPORTS = frozenset({"base64", "hashlib", "hmac", "math", "re", "secrets", "struct"})
# The AutoCAD client package (read-only drawing tools) needs the operating system for exactly this: ctypes for the named pipe and
# process lookups, os for its own pid and LOCALAPPDATA, threading for one-request-at-a-time, time for deadlines. It may also read
# one file, the discovery record. Every other rule of this guard applies to it, and no other file gets these allowances.
CLIENT_PACKAGE_EXTRA_IMPORTS = frozenset({"ctypes", "os", "threading", "time"})
CLIENT_PACKAGE_ALLOWED_FINDING = re.compile(r"session\.py:\d+ forbidden attribute call \.read_bytes\(\)$")
FORBIDDEN_BUILTIN_CALLS = {
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars",
}  # fmt: skip
FORBIDDEN_ATTRIBUTE_CALLS = {
    "system", "popen", "startfile", "spawn", "spawnl", "spawnv", "execv", "execl", "Popen",
    "check_call", "check_output", "remove", "unlink", "rmdir", "rmtree", "rename", "makedirs", "mkdir",
    "touch", "write_text", "write_bytes", "read_text", "read_bytes", "iterdir", "glob", "rglob", "walk",
    "listdir", "scandir", "chmod", "symlink_to", "bind", "listen", "connect", "urlopen", "load_library",
}  # fmt: skip


def scan_source(source: str, filename: str = "<src>", extra_imports: frozenset[str] = frozenset()) -> list[str]:
    """Return a list of policy violations found in ``source``."""
    problems: list[str] = []
    tree = ast.parse(source, filename)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_TOP_LEVEL_IMPORTS | extra_imports:
                    problems.append(f"{filename}:{node.lineno} forbidden import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            if node.level == 0 and top not in ALLOWED_TOP_LEVEL_IMPORTS | extra_imports:
                problems.append(f"{filename}:{node.lineno} forbidden import from {node.module}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_BUILTIN_CALLS:
                problems.append(f"{filename}:{node.lineno} forbidden builtin call {func.id}()")
            if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRIBUTE_CALLS:
                problems.append(f"{filename}:{node.lineno} forbidden attribute call .{func.attr}()")
            if isinstance(func, ast.Name) and func.id == "print":
                problems.append(f"{filename}:{node.lineno} print() is forbidden (stdout is protocol-only)")
        elif isinstance(node, ast.Attribute) and node.attr in {"stdout", "__stdout__"}:
            problems.append(f"{filename}:{node.lineno} direct reference to .{node.attr}")
    return problems


def test_source_scanner_detects_violations():
    """Guard against a vacuous scan: the scanner must flag deliberately bad code."""
    bad = (
        "import subprocess, socket\n"
        "import os\n"
        "eval('1')\n"
        "open('x')\n"
        "subprocess.run(['calc'])\n"
        "print('x')\n"
        "import sys; sys.stdout.write('x')\n"
        "from pathlib import Path; Path('.').iterdir()\n"
    )
    problems = scan_source(bad)
    joined = "\n".join(problems)
    for expected in ("import subprocess", "import socket", "import os", "eval()", "open()", "print()", ".stdout", ".iterdir()"):
        assert expected in joined, f"scanner missed: {expected}\n{joined}"


def test_package_source_has_no_forbidden_capabilities():
    files = sorted(PACKAGE_DIR.rglob("*.py"))
    assert len(files) >= 6
    problems: list[str] = []
    for path in files:
        problems += _scan_package_file(path)
    assert problems == [], "\n".join(problems)


def _scan_package_file(path: Path) -> list[str]:
    package = path.relative_to(PACKAGE_DIR).parts[:1]
    extra = {("ipc_protocol",): PROTOCOL_PACKAGE_EXTRA_IMPORTS, ("autocad_client",): CLIENT_PACKAGE_EXTRA_IMPORTS}.get(package, frozenset())
    found = scan_source(path.read_text(encoding="utf-8"), str(path.relative_to(PROJECT_ROOT)), extra)
    if package == ("autocad_client",):
        excused = [p for p in found if CLIENT_PACKAGE_ALLOWED_FINDING.search(p)]
        assert len(excused) <= 1, "the client package may read exactly one file"
        found = [p for p in found if p not in excused]
    return found


def test_protocol_import_allowance_is_narrow_and_other_rules_still_apply():
    assert PROTOCOL_PACKAGE_EXTRA_IMPORTS == {"base64", "hashlib", "hmac", "math", "re", "secrets", "struct"}
    assert scan_source("import hashlib\nimport hmac\n", "x.py", PROTOCOL_PACKAGE_EXTRA_IMPORTS) == []
    assert scan_source("import hashlib\n", "x.py"), "the allowance must not apply outside ipc_protocol"
    for bad in ("socket", "subprocess", "os", "ctypes", "multiprocessing", "asyncio", "http", "urllib", "pickle", "shutil", "time"):
        assert scan_source(f"import {bad}\n", "x.py", PROTOCOL_PACKAGE_EXTRA_IMPORTS), f"{bad} must stay forbidden inside ipc_protocol"
    assert scan_source("x = eval('1')\n", "x.py", PROTOCOL_PACKAGE_EXTRA_IMPORTS), "forbidden calls still apply"
    assert scan_source("import re\nsock.bind(1)\n", "x.py", PROTOCOL_PACKAGE_EXTRA_IMPORTS), "attribute-call rules still apply"
    for path in PACKAGE_DIR.rglob("*.py"):  # no file outside the two packages relies on an allowance
        if path.relative_to(PACKAGE_DIR).parts[:1] not in (("ipc_protocol",), ("autocad_client",)):
            assert scan_source(path.read_text(encoding="utf-8"), str(path)) == [], path


def test_client_import_allowance_is_narrow():
    assert CLIENT_PACKAGE_EXTRA_IMPORTS == {"ctypes", "os", "threading", "time"}
    for bad in ("socket", "subprocess", "multiprocessing", "asyncio", "http", "urllib", "pickle", "shutil", "winreg"):
        assert scan_source(f"import {bad}\n", "x.py", CLIENT_PACKAGE_EXTRA_IMPORTS), f"{bad} must stay forbidden in autocad_client"
    for bad in ("os.system('calc')", "os.remove('x')", "open('x')", "eval('1')"):
        assert scan_source(f"import os\n{bad}\n", "x.py", CLIENT_PACKAGE_EXTRA_IMPORTS), bad


CAD_ACCESS_TOKENS = [
    "win32com", "comtypes", "pythonnet", "pyautocad", "ezdxf", "accoreconsole", "acad.exe",
    "AcadApplication", "GetActiveObject", "Dispatch(", ".dwg", ".dxf", "clr.",
]  # fmt: skip


def test_package_source_has_no_cad_or_dwg_access_code():
    """No COM automation, no DWG/DXF parsing, no launching of AutoCAD. The one allowed mention is the peer check of the pipe server."""
    peer_check = 'ALLOWED_CONNECTOR_IMAGES: tuple[str, ...] = (r"C:\\Program Files\\Autodesk\\AutoCAD 2026\\acad.exe",)'
    haystack = "\n".join(p.read_text(encoding="utf-8") for p in PACKAGE_DIR.rglob("*.py"))
    assert haystack.count(peer_check.replace("\\\\", "\\")) == 1
    haystack = haystack.replace(peer_check.replace("\\\\", "\\"), "")
    found = [token for token in CAD_ACCESS_TOKENS if token.lower() in haystack.lower()]
    assert found == [], f"CAD/DWG access tokens present in source: {found}"


def test_no_package_data_or_dwg_files_in_project_tree():
    skip = {".venv", "__pycache__", ".pytest_cache"}
    dwg = [
        p for p in PROJECT_ROOT.rglob("*")
        if p.suffix.lower() in {".dwg", ".dxf", ".dwt", ".dws"} and not any(part in skip for part in p.parts)
    ]  # fmt: skip
    assert dwg == []


# --------------------------------------------------------------------------------------
# Configuration cannot unlock capabilities; logging cannot reach stdout
# --------------------------------------------------------------------------------------
def test_capability_flags_cannot_be_enabled_via_environment(make_session):
    env = {
        "CLAUDE_CAD_BRIDGE_AUTOCAD_CONNECTED": "1",
        "CLAUDE_CAD_BRIDGE_DRAWING_ACCESS_ENABLED": "1",
        "CLAUDE_CAD_BRIDGE_DRAWING_WRITE_ACCESS_ENABLED": "1",
        "AUTOCAD_CONNECTED": "true",
        "DRAWING_ACCESS_ENABLED": "true",
        "DRAWING_WRITE_ACCESS_ENABLED": "true",
    }
    s = make_session(extra_env=env)
    s.initialize()
    payload = s.call_tool("cad_health_check")["result"]["structuredContent"]
    assert payload["autocad_connected"] is False
    assert payload["drawing_access_enabled"] is True  # a code constant: the environment changes nothing either way
    assert payload["drawing_write_access_enabled"] is False
    assert s.close() == 0


def test_debug_log_level_cannot_be_enabled():
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    try:
        config.configure_logging({config.LOG_LEVEL_ENV: "DEBUG"})
        assert root.level == logging.INFO
        config.configure_logging({config.LOG_LEVEL_ENV: "bogus"})
        assert root.level == logging.INFO
        config.configure_logging({config.LOG_LEVEL_ENV: "error"})
        assert root.level == logging.ERROR
    finally:
        for handler in list(root.handlers):
            root.removeHandler(handler)
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)


def test_log_handlers_never_target_stdout():
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    try:
        config.configure_logging({config.LOG_TO_FILE_ENV: "1"})
        for handler in root.handlers:
            stream = getattr(handler, "stream", None)
            assert stream is not sys.stdout and stream is not sys.__stdout__
        assert any(getattr(h, "stream", None) is sys.stderr for h in root.handlers)
    finally:
        for handler in list(root.handlers):
            root.removeHandler(handler)
            handler.close()
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)
        # Remove any log file the opt-in test created inside the controlled logs directory.
        created = config.LOG_DIR / config.LOG_FILE_NAME
        if created.exists() and created.stat().st_size == 0:
            created.unlink()


def test_logs_do_not_contain_caller_supplied_secrets(session):
    session.initialize()
    session.call_tool("cad_health_check", {"password": "SECRET_VALUE_CANARY_8841"})
    session.call_tool("SECRET_TOOLNAME_CANARY_8841", {})
    session.request("SECRET_METHOD_CANARY_8841/x")
    assert session.close() == 0
    # Nothing caller-supplied may reach the diagnostics stream.
    for canary in ("SECRET_VALUE_CANARY_8841", "SECRET_TOOLNAME_CANARY_8841", "SECRET_METHOD_CANARY_8841"):
        assert canary not in session.stderr_text, f"{canary} leaked into stderr/log output"
    # The server also never echoes argument values or tool names back in protocol replies.
    # (The SDK's JSON-RPC "method not found" reply does echo the method name to its own caller.)
    assert "SECRET_VALUE_CANARY_8841" not in session.stdout_text
    assert "SECRET_TOOLNAME_CANARY_8841" not in session.stdout_text
    assert_stdout_is_protocol_only(session.stdout_lines)


# --------------------------------------------------------------------------------------
# No network listener
# --------------------------------------------------------------------------------------
def _descendant_pids(root_pid: int) -> set[int]:
    script = "Get-CimInstance Win32_Process | ForEach-Object { '{0},{1}' -f $_.ProcessId, $_.ParentProcessId }"
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout  # fmt: skip
    children: dict[int, list[int]] = {}
    for line in out.splitlines():
        if "," in line:
            pid, ppid = (int(x) for x in line.strip().split(","))
            children.setdefault(ppid, []).append(pid)
    found, frontier = {root_pid}, [root_pid]
    while frontier:
        for child in children.get(frontier.pop(), []):
            if child not in found:
                found.add(child)
                frontier.append(child)
    return found


def _listening_sockets_for(pids: set[int]) -> list[str]:
    """netstat lines for TCP LISTENING sockets and any UDP socket owned by one of ``pids``."""
    netstat = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=60, check=True).stdout
    found = []
    for line in netstat.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in {"TCP", "UDP"}:
            continue
        pid = int(parts[-1]) if parts[-1].isdigit() else -1
        listening = parts[0].upper() == "UDP" or (len(parts) >= 5 and parts[3].upper() == "LISTENING")
        if pid in pids and listening:
            found.append(line.strip())
    return found


@pytest.mark.skipif(sys.platform != "win32", reason="netstat/CIM approach is Windows-specific")
def test_listener_detection_has_a_working_positive_control():
    """Prove the detector is not vacuous: it must see a listener that this very process opens."""
    import os
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        probe.listen(1)
        assert _listening_sockets_for({os.getpid()}), "detector failed to see a known listening socket"


@pytest.mark.skipif(sys.platform != "win32", reason="netstat/CIM approach is Windows-specific")
def test_no_network_listener_is_opened(session):
    session.initialize()
    session.call_tool("cad_health_check")
    pids = _descendant_pids(session.proc.pid)
    assert session.proc.pid in pids and len(pids) >= 1
    offenders = _listening_sockets_for(pids)
    assert offenders == [], f"server process tree opened listening sockets: {offenders}"
    assert session.close() == 0


DEPLOYMENT_ROOT = Path(r"D:\Claude-CAD-Bridge")


def _foreign_principals(sddl_lines: list[str], allowed: set[str]) -> dict[str, int]:
    """Count ACE principals (SDDL aliases or SIDs) that are not in ``allowed``."""
    found: dict[str, int] = {}
    for sddl in sddl_lines:
        for ace in re.findall(r"\([^()]*\)", sddl.split("D:", 1)[1]):
            sid = ace.strip("()").split(";")[-1]
            if sid not in allowed:
                found[sid] = found.get(sid, 0) + 1
    return found


def test_acl_scanner_flags_broad_groups_positive_control():
    """The pre-hardening ACL pattern (Authenticated Users/Users/Everyone) must be detected."""
    before = ["O:S-1-5-21-<account>G:SYD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)(A;ID;0x1200a9;;;BU)(A;;FA;;;WD)"]
    assert _foreign_principals(before, {"BA", "SY", "OW", "CO"}) == {"AU": 1, "BU": 1, "WD": 1}
    after = ["O:S-1-5-21-<account>G:SYD:PAI(A;;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-<account>)(A;OICIIO;GA;;;SY)"]
    assert _foreign_principals(after, {"BA", "SY", "OW", "CO", "S-1-5-21-<account>"}) == {}


@pytest.mark.skipif(
    sys.platform != "win32" or PROJECT_ROOT.resolve() != DEPLOYMENT_ROOT,
    reason="ACL guard applies to the real deployment folder D:\\Claude-CAD-Bridge only",
)
def test_project_tree_acls_grant_only_owner_system_and_administrators(tmp_path):
    """Regression guard for R-11: no broad group (Everyone/Users/Authenticated Users/...) anywhere in the tree.

    Read-only: uses `icacls /save` into a temp file. If this fails after re-creating the venv, the remediation is
    in docs/ACL_HARDENING.md (the venv copies explicit ACEs onto python.exe/pythonw.exe).
    """
    # Absolute System32 paths: a bare name can resolve to GNU whoami/icacls look-alikes first on PATH (Git Bash) and is a needless PATH lookup.
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    me = subprocess.run([os.path.join(system32, "whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=60, check=True)
    my_sid = me.stdout.strip().strip('"').split('","')[-1].strip('"')
    snapshot = tmp_path / "acl.txt"
    subprocess.run(
        [os.path.join(system32, "icacls.exe"), str(PROJECT_ROOT), "/save", str(snapshot), "/T", "/C"], capture_output=True, text=True, timeout=300, check=True
    )
    # icacls writes UTF-16LE, with or without a BOM: bytes.decode("utf-16") accepts both (text mode does not).
    text = snapshot.read_bytes().decode("utf-16")
    entries = [line for line in text.splitlines() if line.startswith(("D:", "O:"))]
    assert len(entries) > 100, "ACL snapshot looks empty"
    offenders = _foreign_principals(entries, {"BA", "SY", "OW", "CO", my_sid})
    assert offenders == {}, f"unexpected principals in project ACLs: {offenders}"


def _pid_alive(pid: int) -> bool:
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, timeout=60).stdout
    return re.search(rf"\b{pid}\b", out) is not None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process-tree check")
def test_terminating_the_server_leaves_no_orphan_processes(session):
    import time

    session.initialize()
    pids = _descendant_pids(session.proc.pid)
    session.proc.terminate()
    session.proc.wait(timeout=15)
    deadline = time.time() + 10
    survivors = {pid for pid in pids if _pid_alive(pid)}
    while survivors and time.time() < deadline:
        time.sleep(0.5)
        survivors = {pid for pid in survivors if _pid_alive(pid)}
    assert survivors == set(), f"processes survived terminate(): {survivors}"


def test_cli_offers_no_transport_or_network_options(make_session):
    s = make_session([sys.executable, "-I", "-m", "claude_cad_bridge.server", "--help"])
    assert s.close() == 0
    help_text = s.stdout_text.lower()
    for word in ("port", "host", "http", "sse", "transport"):
        assert word not in help_text, f"CLI help mentions '{word}'"
