"""End to end: MCP client -> real server process -> named pipe -> plug-in inside AutoCAD 2026 (Core Console) -> a synthetic drawing.

Opt-in, because it needs AutoCAD 2026 on the machine (about half a minute):

    $env:CCB_E2E = '1'; .\\.venv\\Scripts\\python.exe -B -m pytest -v -p no:cacheprovider tests\\test_autocad_e2e.py

It builds the test variant of the plug-in into a temporary folder, draws a small drawing there, and serves it with the production
dispatcher, listener, protocol code and read tools. Two things differ from a real session and are patched in the child process only:
the program accepted as the pipe server is accoreconsole.exe instead of acad.exe, and the discovery folder is temporary.
No drawing of the user is opened. The tests run in file order: the last ones switch the bridge off.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from conftest import PROJECT_ROOT, StdioSession

ACAD = Path(r"C:\Program Files\Autodesk\AutoCAD 2026")
CORE_CONSOLE = ACAD / "accoreconsole.exe"

pytestmark = pytest.mark.skipif(
    os.environ.get("CCB_E2E") != "1" or not CORE_CONSOLE.is_file(),
    reason="opt-in: set CCB_E2E=1 on a machine with AutoCAD 2026",
)

DRAWING_SCRIPT = r'''(setvar "INSUNITS" 4)
(setvar "OSMODE" 0)
(setvar "FILEDIA" 0)
(entmake '((0 . "LAYER") (100 . "AcDbSymbolTableRecord") (100 . "AcDbLayerTableRecord") (2 . "WALLS") (70 . 0) (62 . 1) (6 . "Continuous")))
(entmake '((0 . "LAYER") (100 . "AcDbSymbolTableRecord") (100 . "AcDbLayerTableRecord") (2 . "NOTES") (70 . 0) (62 . 3) (6 . "Continuous")))
(entmake '((0 . "LINE") (8 . "WALLS") (10 0.0 0.0 0.0) (11 5000.0 0.0 0.0)))
(entmake '((0 . "LINE") (8 . "WALLS") (10 5000.0 0.0 0.0) (11 5000.0 3000.0 0.0)))
(entmake '((0 . "CIRCLE") (8 . "0") (10 2500.0 1500.0 0.0) (40 . 450.0)))
(entmake '((0 . "ARC") (8 . "WALLS") (10 1000.0 1000.0 0.0) (40 . 500.0) (50 . 0.0) (51 . 1.5707963267948966)))
(entmake '((0 . "LWPOLYLINE") (100 . "AcDbEntity") (8 . "WALLS") (100 . "AcDbPolyline") (90 . 4) (70 . 1) (10 0.0 0.0) (10 4000.0 0.0) (10 4000.0 2500.0) (10 0.0 2500.0)))
(entmake '((0 . "TEXT") (8 . "NOTES") (10 500.0 500.0 0.0) (40 . 250.0) (1 . "ROOM A")))
(entmake '((0 . "TEXT") (8 . "NOTES") (10 500.0 1500.0 0.0) (40 . 250.0) (1 . "\\U+063A\\U+0631\\U+0641\\U+0629")))
(entmake '((0 . "TEXT") (8 . "NOTES") (10 500.0 2500.0 0.0) (40 . 250.0) (1 . "abc\\U+202Edef\\U+200Bghi")))
(entmake '((0 . "MTEXT") (100 . "AcDbEntity") (8 . "NOTES") (100 . "AcDbMText") (10 1000.0 2000.0 0.0) (40 . 200.0) (1 . "Line one\\PLine two")))
(entmake '((0 . "BLOCK") (2 . "DOOR") (70 . 2) (10 0.0 0.0 0.0)))
(entmake '((0 . "LINE") (8 . "0") (10 0.0 0.0 0.0) (11 900.0 0.0 0.0)))
(entmake '((0 . "ATTDEF") (8 . "0") (10 100.0 100.0 0.0) (40 . 100.0) (1 . "D0") (3 . "Door number") (2 . "NUMBER") (70 . 0)))
(entmake '((0 . "ENDBLK")))
(entmake '((0 . "INSERT") (66 . 1) (2 . "DOOR") (8 . "WALLS") (10 3000.0 0.0 0.0)))
(entmake '((0 . "ATTRIB") (8 . "0") (10 3100.0 100.0 0.0) (40 . 100.0) (1 . "D-01") (2 . "NUMBER") (70 . 0)))
(entmake '((0 . "SEQEND")))
(command "_.DIMLINEAR" '(0.0 0.0 0.0) '(5000.0 0.0 0.0) '(2500.0 -600.0 0.0))
(command "_.SAVEAS" "2018" "@DWG@")
_.QUIT
_Y
'''

SERVE_SCRIPT = r'''(setvar "TRUSTEDPATHS" "@TRUSTED@")
(command "_.NETLOAD" "@DLL@")
CCB_TEST_SERVE
_.QUIT
_Y
'''

# Text of the child processes. The plug-in accepts a client only if its command line mentions the server module.
PATCH = (
    "import pathlib, sys\n"
    "import claude_cad_bridge.autocad_client.session as s\n"
    "s.RUN_DIR = pathlib.Path({run!r})\n"
    "s.ALLOWED_CONNECTOR_IMAGES = ({image!r},)\n"
)
SERVE_MCP = "from claude_cad_bridge.server import main\nsys.exit(main([]))\n"
ONE_CALL = (
    "doc = s._call('cad_list_documents', {{}}, None)['result']['documents'][0]['doc'] if {with_doc} else None\n"
    "try:\n"
    "    s._call({tool!r}, {{}}, doc)\n"
    "except s.ConnectorError as err:\n"
    "    sys.exit('code=' + err.code)\n"
    "sys.exit('code=none')\n"
)


def _forward(path: Path) -> str:
    return str(path).replace("\\", "/")


def _core_console(work: Path, name: str, script: str, env: dict[str, str], drawing: Path | None = None) -> subprocess.Popen:
    script_path = work / f"{name}.scr"
    script_path.write_text(script, encoding="ascii", newline="\r\n")
    isolated = work / "isolated"
    isolated.mkdir(exist_ok=True)
    args = [str(CORE_CONSOLE)]
    if drawing is not None:
        args += ["/i", str(drawing)]
    args += ["/s", str(script_path), "/isolate", "ccbtest", str(isolated), "/l", "en-US"]
    with open(work / f"{name}.log", "wb") as log:
        return subprocess.Popen(args, cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env={**os.environ, **env})


def _log_tail(work: Path, name: str) -> str:
    return (work / f"{name}.log").read_bytes().decode("utf-16-le", "replace")[-2500:]


class Bridge:
    def __init__(self, work: Path, run: Path, drawing: Path, server: StdioSession, plugin: subprocess.Popen) -> None:
        self.work, self.run, self.drawing, self.server, self.plugin = work, run, drawing, server, plugin
        self.digest = hashlib.sha256(drawing.read_bytes()).hexdigest()
        self.doc = ""

    def ok(self, tool: str, **arguments: Any) -> dict[str, Any]:
        reply = self.server.call_tool(tool, arguments)["result"]
        assert reply["isError"] is False, reply
        return reply["structuredContent"]

    def error(self, tool: str, **arguments: Any) -> str:
        reply = self.server.call_tool(tool, arguments)["result"]
        assert reply["isError"] is True, reply
        return reply["content"][0]["text"]

    def first(self, dxf_type: str) -> dict[str, Any]:
        rows = self.ok("cad_query_entities", doc=self.doc, types=[dxf_type])["entities"]
        assert rows, dxf_type
        return self.ok("cad_get_entity", doc=self.doc, handle=rows[0]["handle"])["entity"]

    def direct(self, tool: str, *, marked: bool, with_doc: bool = False) -> str:
        """One request from a fresh client process, with or without the marker in its command line; returns the error code."""
        code = PATCH.format(run=str(self.run), image=str(CORE_CONSOLE)) + ONE_CALL.format(tool=tool, with_doc=with_doc)
        if marked:
            code += "# claude_cad_bridge.server\n"
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, cwd=str(PROJECT_ROOT))
        assert "code=" in done.stderr, done.stderr
        return done.stderr.strip().rsplit("code=", 1)[1]


@pytest.fixture(scope="module")
def bridge(tmp_path_factory):
    work = tmp_path_factory.mktemp("ccb_e2e")
    run = work / "run"
    run.mkdir()
    plugin_dir = work / "plugin"
    built = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PROJECT_ROOT / "connector" / "build.ps1"), "-Test", "-OutDir", str(plugin_dir)],
        capture_output=True, text=True, timeout=240,
    )  # fmt: skip
    assert built.returncode == 0, built.stdout + built.stderr

    drawing = work / "synthetic.dwg"
    draw = _core_console(work, "draw", DRAWING_SCRIPT.replace("@DWG@", _forward(drawing)), {})
    draw.wait(timeout=180)
    assert drawing.is_file(), _log_tail(work, "draw")

    script = SERVE_SCRIPT.replace("@TRUSTED@", str(plugin_dir).replace("\\", "\\\\")).replace("@DLL@", _forward(plugin_dir / "ClaudeCadBridge.dll"))
    env = {"CCB_TEST_RUN_DIR": str(run), "CCB_TEST_UI": "1", "CCB_TEST_MARKER": "claude_cad_bridge.server"}
    plugin = _core_console(work, "serve", script, env, drawing)
    server = None
    try:
        started = time.monotonic()
        while not (run / "ready").exists():
            assert plugin.poll() is None and time.monotonic() - started < 120, _log_tail(work, "serve")
            time.sleep(0.2)
        server = StdioSession([sys.executable, "-I", "-c", PATCH.format(run=str(run), image=str(CORE_CONSOLE)) + SERVE_MCP])
        server.initialize()
        yield Bridge(work, run, drawing, server, plugin)
    finally:
        if server is not None:
            server.kill()
        (run / "stop").write_text("stop")
        try:
            plugin.wait(timeout=30)
        except subprocess.TimeoutExpired:
            plugin.kill()  # the Core Console process this fixture started
            plugin.wait(timeout=10)


def test_the_exposed_drawing_is_listed_by_name_without_its_path(bridge):
    answer = bridge.ok("cad_list_documents")
    (document,) = answer["documents"]
    assert document["name"] == "synthetic.dwg" and document["doc"].startswith("d-")
    assert str(bridge.work) not in str(answer)
    bridge.doc = document["doc"]


def test_summary_has_units_and_counts_per_type(bridge):
    summary = bridge.ok("cad_get_document_summary", doc=bridge.doc)
    counts = {row["type"]: row["count"] for row in summary["entities_by_type"]}
    assert counts == {"ARC": 1, "CIRCLE": 1, "DIMENSION": 1, "INSERT": 1, "LINE": 2, "LWPOLYLINE": 1, "MTEXT": 1, "TEXT": 3}
    assert summary["units"] == "Millimeters" and summary["model_space_entities"] == 11
    assert "Model" in summary["layouts"] and summary["untrusted_content"] is True


def test_layers_with_colors(bridge):
    layers = {row["name"]: row for row in bridge.ok("cad_list_layers", doc=bridge.doc)["layers"]}
    assert layers["WALLS"]["color_index"] == 1 and layers["NOTES"]["color_index"] == 3 and layers["0"]["on"] is True


def test_layers_are_paged(bridge):
    page = bridge.ok("cad_list_layers", doc=bridge.doc, limit=2)
    assert len(page["layers"]) == 2 and page["truncated"] is True and page["next_offset"] == 2
    rest = bridge.ok("cad_list_layers", doc=bridge.doc, offset=2)
    assert rest["truncated"] is False and "next_offset" not in rest
    assert len(page["layers"]) + len(rest["layers"]) == rest["total"]


def test_entities_are_paged_and_filtered_by_layer(bridge):
    everything = bridge.ok("cad_query_entities", doc=bridge.doc, limit=200)
    assert everything["matched"] == 11 and everything["truncated"] is False
    handles: list[str] = []
    offset = 0
    while True:
        page = bridge.ok("cad_query_entities", doc=bridge.doc, offset=offset, limit=4)
        handles += [row["handle"] for row in page["entities"]]
        if "next_offset" not in page:
            break
        offset = page["next_offset"]
    assert handles == [row["handle"] for row in everything["entities"]]
    notes = bridge.ok("cad_query_entities", doc=bridge.doc, layer="notes")
    assert {row["type"] for row in notes["entities"]} == {"TEXT", "MTEXT"} and notes["matched"] == 4


def test_line_geometry(bridge):
    line = bridge.first("LINE")
    assert line["start"] == ["0", "0", "0"] and line["end"] == ["5000", "0", "0"] and line["length"] == "5000"


def test_circle_geometry(bridge):
    circle = bridge.first("CIRCLE")
    assert circle["center"] == ["2500", "1500", "0"] and circle["radius"] == "450" and circle["area"].startswith("636172.5123")


def test_arc_geometry(bridge):
    arc = bridge.first("ARC")
    assert arc["radius"] == "500" and arc["start_angle_deg"] == "0" and arc["end_angle_deg"] == "90"


def test_closed_polyline_vertices_and_area(bridge):
    polyline = bridge.first("LWPOLYLINE")
    assert polyline["vertex_count"] == 4 and polyline["closed"] is True and polyline["area"] == "10000000"
    assert [v["point"] for v in polyline["vertices"]] == [["0", "0", "0"], ["4000", "0", "0"], ["4000", "2500", "0"], ["0", "2500", "0"]]


def test_latin_arabic_and_hostile_text(bridge):
    texts = [row["text"] for row in bridge.ok("cad_query_entities", doc=bridge.doc, types=["TEXT"])["entities"]]
    assert texts == ["ROOM A", "\u063a\u0631\u0641\u0629", "abcdefghi"]  # the bidi override and the zero-width space are stripped


def test_multiline_text(bridge):
    mtext = bridge.first("MTEXT")
    assert "Line one" in mtext["text"] and "Line two" in mtext["text"] and "\n" not in mtext["text"]


def test_block_name_and_attributes(bridge):
    insert = bridge.first("INSERT")
    assert insert["block"] == "DOOR" and insert["position"] == ["3000", "0", "0"]
    assert insert["attributes"] == [{"tag": "NUMBER", "text": "D-01"}]


def test_dimension_measurement(bridge):
    assert bridge.first("DIMENSION")["measurement"] == "5000"


def test_unknown_handle_is_an_answer_not_an_error(bridge):
    answer = bridge.ok("cad_get_entity", doc=bridge.doc, handle="FFFFFF")
    assert answer["found"] is False and "entity" not in answer


def test_a_drawing_that_was_not_exposed_cannot_be_named(bridge):
    assert "not exposed" in bridge.error("cad_get_document_summary", doc="d-0000000000000000")


def test_invalid_arguments_are_refused_before_anything_is_sent(bridge):
    assert "Invalid arguments" in bridge.error("cad_query_entities", doc=bridge.doc, command="_.ERASE")
    assert "Invalid arguments" in bridge.error("cad_get_entity", doc=bridge.doc, handle="(command)")


def test_parallel_calls_from_the_host_all_get_answers(bridge):
    ids = []
    for number in range(4):
        request_id = 9000 + number
        ids.append(request_id)
        bridge.server.send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": "cad_list_layers", "arguments": {"doc": bridge.doc}}})
    replies = [bridge.server.recv(timeout=60) for _ in ids]
    assert sorted(reply["id"] for reply in replies) == ids
    assert all(reply["result"]["isError"] is False for reply in replies), replies


def test_a_tool_the_plugin_does_not_have_is_refused(bridge):
    assert bridge.direct("cad_erase_everything", marked=True, with_doc=True) == "E_UNKNOWN_TOOL"


def test_a_client_that_is_not_the_mcp_server_is_refused(bridge):
    # The refusal is deliberately uniform on the wire: a rejected client learns nothing beyond "authentication failed".
    assert bridge.direct("cad_list_documents", marked=False) == "E_AUTH"


def test_the_drawing_file_was_not_touched(bridge):
    assert hashlib.sha256(bridge.drawing.read_bytes()).hexdigest() == bridge.digest


def test_a_modification_during_a_read_switches_the_bridge_off(bridge):
    assert bridge.direct("cad_test_violation", marked=True, with_doc=True) == "E_UNEXPECTED_MODIFICATION"
    deadline = time.monotonic() + 5
    while (bridge.run / "connection.json").exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not (bridge.run / "connection.json").exists()


def test_once_off_the_user_is_told_how_to_switch_it_on(bridge):
    assert "CCB_ENABLE" in bridge.error("cad_list_documents")


COMMANDS_SCRIPT = r'''(defun note (label / out)
  (setq out (open "@SEEN@" "a"))
  (write-line (strcat label "=" (if (findfile "@RECORD@") "on" "off")) out)
  (close out)
  (princ))
(setvar "TRUSTEDPATHS" "@TRUSTED@")
(command "_.NETLOAD" "@DLL@")
(note "after_load")
CCB_ENABLE
No
(note "after_no")
CCB_ENABLE

(note "after_just_enter")
CCB_ENABLE
Yes
(note "after_yes")
CCB_STATUS
CCB_DISABLE
(note "after_disable")
_.QUIT
_Y
'''


def test_the_commands_the_user_types_switch_the_bridge_on_and_off(bridge):
    """The plug-in is loaded and left alone: nothing listens until CCB_ENABLE is answered with Yes, and CCB_DISABLE removes the record."""
    base = bridge.work / "commands"
    base.mkdir()
    seen = base / "seen.txt"
    plugin_dir = bridge.work / "plugin"
    script = COMMANDS_SCRIPT
    for placeholder, value in {
        "@SEEN@": _forward(seen),
        "@RECORD@": _forward(base / "run" / "connection.json"),
        "@TRUSTED@": str(plugin_dir).replace("\\", "\\\\"),
        "@DLL@": _forward(plugin_dir / "ClaudeCadBridge.dll"),
    }.items():
        script = script.replace(placeholder, value)
    process = _core_console(bridge.work, "commands", script, {"CCB_TEST_BASE_DIR": str(base)}, bridge.drawing)
    try:
        process.wait(timeout=120)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)
        pytest.fail(_log_tail(bridge.work, "commands"))
    assert seen.is_file(), _log_tail(bridge.work, "commands")
    assert seen.read_text().split() == [
        "after_load=off", "after_no=off", "after_just_enter=off", "after_yes=on", "after_disable=off",
    ], _log_tail(bridge.work, "commands")


def test_no_key_reached_the_logs_or_the_audit_trail(bridge):
    audit = "".join(path.read_text(encoding="utf-8") for path in bridge.run.glob("connector-*.jsonl"))
    assert '"enabled"' in audit and "key_b64u" not in audit and "key_b64u" not in bridge.server.stderr_text
    assert "ROOM A" not in audit and "ROOM A" not in bridge.server.stderr_text  # nor any drawing content
