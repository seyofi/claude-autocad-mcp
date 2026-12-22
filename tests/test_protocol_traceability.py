"""G1A traceability and boundary guards: every protocol requirement maps to tests, the evidence matrix in the report is not allowed to
drift from the code, and the protocol library stays isolated from the MCP server, the tool registry and the capability flags."""
from __future__ import annotations

import ast
import re
import subprocess
import sys

from conftest import PACKAGE_DIR, PROJECT_ROOT

TEST_FILES = ["test_protocol_conformance.py", "test_protocol_properties.py", "test_protocol_amendment.py", "test_protocol_v3.py", "test_protocol_v3_streams.py",
              "test_protocol_traceability.py"]  # fmt: skip
REPORT = PROJECT_ROOT / "docs" / "G1A2_PMA_EVIDENCE.md"  # the living matrix (the G1A and G1A.1 reports are historical)
TAG = re.compile(r"\b(PT-\d{2}|NT-\d{2}|AM-\d|L-\d{2}|TV-\d{2}|AC-\d{2}|CTL-\d{2}|KG-\d|(?:FM|CT|ST|SD|IO|KY)-\d{2}[a-e]?|SD-X\d|MT-D\d|IP-P\d|E_[A-Z_]+)\b")
BEGIN, END = "<!-- MATRIX:BEGIN -->", "<!-- MATRIX:END -->"


def collect() -> dict[str, dict[str, str]]:
    """test function -> {'requirement': text, 'threat': text} from the docstrings of the G1A test files."""
    found: dict[str, dict[str, str]] = {}
    for name in TEST_FILES:
        tree = ast.parse((PROJECT_ROOT / "tests" / name).read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                doc = ast.get_docstring(node) or ""
                req = re.search(r"Requirement:\s*(.*?)(?:\s*Threat:|$)", doc, re.S)
                threat = re.search(r"Threat:\s*(.*)", doc, re.S)
                found[node.name] = {"file": name, "requirement": req.group(1).strip() if req else "", "threat": threat.group(1).strip() if threat else ""}
    return found


def build_matrix() -> str:
    tests = collect()
    by_tag: dict[str, list[str]] = {}
    for fn, info in tests.items():
        for tag in sorted(set(TAG.findall(info["requirement"]))):
            by_tag.setdefault(tag, []).append(fn)

    def order(tag: str) -> tuple[int, str]:
        rank = {"PT": 0, "NT": 1, "AM": 2, "L": 3, "TV": 4, "AC": 5, "CTL": 6, "KG": 7, "FM": 8, "CT": 9, "ST": 10, "SD": 11, "IO": 12, "MT": 13, "KY": 14, "IP": 15, "E": 16}
        return rank[tag.split("-")[0].split("_")[0]], tag

    lines = ["| Requirement | Tests (functions in `tests/test_protocol_*.py`) |", "|---|---|"]
    for tag in sorted(by_tag, key=order):
        lines.append(f"| {tag} | " + ", ".join(f"`{fn}`" for fn in sorted(by_tag[tag])) + " |")
    return "\n".join(lines)


def build_threats() -> str:
    lines = ["| Test | Threat addressed |", "|---|---|"]
    for fn, info in collect().items():
        lines.append(f"| `{fn}` | " + " ".join(info["threat"].split()).replace("|", "/") + " |")
    return "\n".join(lines)


def test_every_test_states_its_requirement_and_the_threat_it_addresses():
    """Requirement: G1A acceptance (documented threat per negative test). Threat: tests without a stated purpose."""
    tests = collect()
    assert len(tests) >= 120
    for fn, info in tests.items():
        assert info["requirement"] and info["threat"], f"{fn}: needs 'Requirement:' and 'Threat:' in its docstring"


def test_all_protocol_tests_pt01_to_pt35_and_limits_are_covered():
    """Requirement: G1A acceptance (traceability). Threat: a protocol requirement with no test."""
    tags = {t for info in collect().values() for t in TAG.findall(info["requirement"])}
    missing = [f"PT-{n:02d}" for n in range(1, 36) if f"PT-{n:02d}" not in tags]
    missing += [f"L-{n:02d}" for n in range(1, 13) if f"L-{n:02d}" not in tags]
    missing += [f"TV-{n:02d}" for n in (1, 2, 3, 4) if f"TV-{n:02d}" not in tags]
    missing += [f"NT-{n:02d}" for n in range(1, 27) if f"NT-{n:02d}" not in tags]
    missing += [f"AM-{n}" for n in (1, 2, 4, 5, 6) if f"AM-{n}" not in tags]
    assert missing == [], missing
    v3 = (["FM-01", "FM-02", "FM-04", "FM-05", "FM-06", "FM-07", "FM-08", "FM-09", "FM-10", "FM-11", "FM-12", "FM-13"]
          + ["CT-01", "CT-02", "CT-03", "CT-04", "CT-05", "CT-05b", "CT-06", "CT-07", "CT-08", "CT-09"]
          + ["ST-01", "ST-02", "ST-02b", "ST-03", "ST-04", "ST-05", "ST-06", "ST-07", "ST-08", "ST-09", "ST-10", "ST-11"]
          + ["SD-01", "SD-02", "SD-03", "SD-04", "SD-04b", "SD-05", "SD-05b", "SD-06", "SD-07", "SD-08", "SD-09", "SD-10", "SD-10a", "SD-10b", "SD-10c", "SD-10d", "SD-10e", "SD-11",
             "SD-12", "SD-13", "SD-14", "SD-15", "SD-16", "SD-X1", "SD-X2", "SD-X3", "SD-X4"]
          + [f"IO-{n:02d}" for n in range(1, 11)] + ["MT-D1", "KY-01", "KY-02", "KY-03", "IP-P1", "TV-06", "TV-07", "TV-08"])  # fmt: skip
    absent = [t for t in v3 if t not in tags]
    assert absent == [], f"CCB-IPC/3 matrix rows (R2 section 8) without a test: {absent}"
    from claude_cad_bridge.ipc_protocol.errors import MESSAGES

    untested = [code for code in MESSAGES if code not in tags]
    assert untested == [], f"error codes without any test tag: {untested}"


def test_the_evidence_matrix_in_the_report_matches_the_tests():
    """Requirement: G1A acceptance (traceability matrix). Threat: a report that drifts from the code it describes."""
    text = REPORT.read_text(encoding="utf-8")
    assert BEGIN in text and END in text
    block = text.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    assert block == build_matrix().strip(), "regenerate the matrix block (tests/test_protocol_traceability.py::build_matrix)"
    assert "<!-- THREATS:BEGIN -->" in text and "<!-- THREATS:END -->" in text
    threats = text.split("<!-- THREATS:BEGIN -->", 1)[1].split("<!-- THREATS:END -->", 1)[0].strip()
    assert threats == build_threats().strip(), "regenerate the threat table block"
    names = set(re.findall(r"`(test_[a-z0-9_]+)`", text))
    assert names <= set(collect()), sorted(names - set(collect()))


def test_protocol_library_is_isolated_from_the_server_registry_and_flags():
    """Requirement: only the AutoCAD client package uses the protocol library, and write access stays off. Threat: protocol code reachable from unrelated server code."""
    for path in PACKAGE_DIR.rglob("*.py"):
        if path.relative_to(PACKAGE_DIR).parts[:1] in (("ipc_protocol",), ("autocad_client",)):
            continue
        assert "ipc_protocol" not in path.read_text(encoding="utf-8"), f"{path.name} must not reference the protocol library"
    probe = ("import sys, claude_cad_bridge.server, claude_cad_bridge.tools as t, claude_cad_bridge.config as c;"
             "assert not any('ipc_protocol' in m for m in sys.modules), 'server imports the protocol library';"
             "assert sorted(t.REGISTRY) == sorted(c.APPROVED_TOOL_NAMES), sorted(t.REGISTRY);"
             "assert all(spec.read_only for spec in t.REGISTRY.values());"
             "assert (c.DRAWING_WRITE_ACCESS_ENABLED, c.ALLOW_STATE_CHANGING_TOOLS) == (False, False);"
             "print('isolated')")
    result = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0 and result.stdout.strip() == "isolated", result.stderr


def test_protocol_package_contains_no_transport_or_cad_access_code():
    """Requirement: G1A prohibitions (no named pipe, socket, file, process or AutoCAD access). Threat: scope creep into transport/IPC code."""
    forbidden = ("socket", "subprocess", "ctypes", "multiprocessing", "asyncio", "threading", "open(", "os.", "pathlib", "NamedPipe", "win32", "Autodesk", "AcMgd", "LockDocument", "\\\\.\\pipe")
    for path in (PACKAGE_DIR / "ipc_protocol").glob("*.py"):
        body = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in body, f"{path.name} contains {needle!r}"
    assert len(list((PACKAGE_DIR / "ipc_protocol").glob("*.py"))) == 10
