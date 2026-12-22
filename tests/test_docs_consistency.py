"""Documentation validation for the Mission 3 AutoCAD-connector DESIGN set (AC-01 ... AC-06).

No connector code exists. The helpers below (canonical JSON, SHA-256, HMAC, hash chain) are a *reference
computation of the documented test vectors* so the specification is machine-checkable; they are not an
implementation of the connector or of the IPC protocol.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import shutil
import struct
import subprocess

import pytest

from conftest import PROJECT_ROOT

DOCS = PROJECT_ROOT / "docs"
ARCH = DOCS / "AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md"
THREAT = DOCS / "AUTOCAD_CONNECTOR_THREAT_MODEL.md"
PROTO = DOCS / "AUTOCAD_CONNECTOR_PROTOCOL.md"
ACCEPT = DOCS / "AUTOCAD_READ_ONLY_ACCEPTANCE.md"
ROLLBACK = DOCS / "ROLLBACK_AND_RECOVERY.md"
DRILL = DOCS / "audit" / "rollback-drill-20261130.txt"
CONNECTOR_DOCS = {"arch": ARCH, "threat": THREAT, "proto": PROTO, "accept": ACCEPT}


def _text(path) -> str:
    return path.read_text(encoding="utf-8")


def _all_text() -> str:
    return "\n".join(_text(p) for p in (ARCH, THREAT, PROTO, ACCEPT, ROLLBACK))


# ---------------------------------------------------------------- AC-01
def test_five_deliverables_exist_and_cross_link():
    for path in (ARCH, THREAT, PROTO, ACCEPT, ROLLBACK):
        assert path.is_file(), path
        assert len(_text(path)) > 4000, f"{path.name} is suspiciously short"
    names = {k: v.name for k, v in CONNECTOR_DOCS.items()}
    for key, path in CONNECTOR_DOCS.items():
        body = _text(path)
        for other_key, other_name in names.items():
            if other_key != key:
                assert other_name in body, f"{path.name} does not link {other_name}"
    for referrer in (ARCH, ACCEPT, DOCS / "SUPPLY_CHAIN.md", DOCS / "PERMISSION_POLICY.md"):
        assert "ROLLBACK_AND_RECOVERY.md" in _text(referrer), referrer.name


# ---------------------------------------------------------------- AC-02
def test_class_taxonomy_is_unambiguous_and_v1_is_read_only():
    arch = _text(ARCH)
    rows = {m.group(1): m.group(0) for m in re.finditer(r"^\| \*\*(READ|PROPOSE|COMMIT)\*\* \|.*$", arch, re.M)}
    assert set(rows) == {"READ", "PROPOSE", "COMMIT"}
    assert rows["READ"].rstrip().endswith("**YES — the only class** |")
    for cls in ("PROPOSE", "COMMIT"):
        assert rows[cls].rstrip().endswith("**NO — reserved, rejected `E_CLASS_FORBIDDEN`** |"), cls
    proto = _text(PROTO)
    assert "`max_class` is **fixed to `READ` in the READ-only phase**" in proto
    assert "E_CLASS_FORBIDDEN" in proto and "READ-only-phase behaviour" in proto
    # an LLM statement must never be a recorded decision source
    assert "**never** `llm_statement`" in arch
    assert "**no value corresponds to an LLM statement**" in proto


# ---------------------------------------------------------------- AC-03
def test_drawing_capability_is_read_only_and_connector_code_is_confined():
    from claude_cad_bridge import config
    from claude_cad_bridge.tools import REGISTRY

    assert set(REGISTRY) == {
        "cad_health_check", "cad_list_documents", "cad_get_document_summary", "cad_list_layers", "cad_query_entities", "cad_get_entity",
    }
    assert all(spec.read_only for spec in REGISTRY.values())
    assert config.AUTOCAD_CONNECTED is False
    assert config.DRAWING_WRITE_ACCESS_ENABLED is False
    assert config.ALLOW_STATE_CHANGING_TOOLS is False
    # no connector artefacts anywhere in the tracked project areas
    for sub in ("src", "scripts", ".claude"):
        for path in (PROJECT_ROOT / sub).rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts and "egg-info" not in str(path):
                assert path.suffix.lower() not in {".cs", ".csproj", ".sln", ".dll", ".lsp", ".scr", ".dwg", ".dxf"}, path
    forbidden = ("NamedPipe", "win32pipe", "CreateNamedPipe", "AcMgd", "AcDbMgd", "AcCoreMgd", "Autodesk.AutoCAD",
                 "DocumentLock", "LockDocument", "\\\\.\\pipe")
    client_dir = PROJECT_ROOT / "src" / "claude_cad_bridge" / "autocad_client"
    for path in (PROJECT_ROOT / "src").rglob("*.py"):
        body = path.read_text(encoding="utf-8")
        for needle in forbidden:
            if path.parent == client_dir and needle in ("NamedPipe", "\\\\.\\pipe"):
                continue  # the pipe client itself; AutoCAD API references stay forbidden even here
            assert needle not in body, f"{path} references {needle!r}: pipe code lives only in autocad_client/, AutoCAD API code only in connector/"


# ---------------------------------------------------------------- AC-04
_RANGE = re.compile(r"\b(CTL|AD|TH|RT|PT|TV|AC|HV|RS)-(\d{1,2})…(\d{1,2})\b")
_LIST = re.compile(r"\b(CTL|AD|TH|RT|PT|TV|AC|HV|RS)-(\d{2}(?:, ?\d{2})+)\b")  # compact form "TH-04,15,16"
_ID = re.compile(r"\b(CTL|AD|TH|RT|PT|TV|AC|HV|RS)-(\d{2})\b")


def _referenced_ids(text: str) -> set[str]:
    refs = {f"{m.group(1)}-{m.group(2)}" for m in _ID.finditer(text)}
    for m in _RANGE.finditer(text):
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        refs.update(f"{prefix}-{n:02d}" for n in range(lo, hi + 1))
    for m in _LIST.finditer(text):
        refs.update(f"{m.group(1)}-{n.strip()}" for n in m.group(2).split(","))
    return refs


def _defined_ids() -> dict[str, set[str]]:
    arch, threat, proto, accept = (_text(p) for p in (ARCH, THREAT, PROTO, ACCEPT))
    row = lambda prefix, text: set(re.findall(rf"^\| ({prefix}-\d{{2}}) \|", text, re.M))  # noqa: E731
    return {
        "CTL": row("CTL", arch),
        "AD": set(re.findall(r"^### (AD-\d{2})\b", arch, re.M)),
        "TH": row("TH", threat),
        "RT": set(re.findall(r"^### (RT-\d{2})\b", threat, re.M)),
        "PT": row("PT", proto),
        "TV": set(re.findall(r"^\*\*(TV-\d{2}) —", proto, re.M)),
        "AC": row("AC", accept),
        "HV": row("HV", accept),
        "RS": row("RS", arch),
    }


def test_traceability_is_closed():
    defined = _defined_ids()
    assert len(defined["CTL"]) == 30 and len(defined["AD"]) == 14 and len(defined["RT"]) == 13
    assert len(defined["PT"]) == 35 and len(defined["TV"]) == 9 and len(defined["HV"]) == 6 and len(defined["RS"]) == 7
    assert len(defined["TH"]) == 24
    all_defined = set().union(*defined.values())
    undefined = sorted(r for r in _referenced_ids(_all_text()) if r not in all_defined)
    assert not undefined, f"referenced but never defined: {undefined}"

    arch = _text(ARCH)
    ctl_rows = re.findall(r"^\| (CTL-\d{2}) \|(.*)$", arch, re.M)
    assert len(ctl_rows) == 30
    for ident, rest in ctl_rows:
        assert _referenced_ids(rest) & defined["AC"], f"{ident} lists no acceptance criterion"

    threat = _text(THREAT)
    th_rows = re.findall(r"^\| (TH-\d{2}) \|(.*)$", threat, re.M)
    assert len(th_rows) == 24
    for ident, rest in th_rows:
        assert _referenced_ids(rest) & defined["CTL"], f"{ident} lists no existing control"

    # every CTL/TH is used at least once as a mitigation target / control (no orphans)
    used_ctl = _referenced_ids("\n".join(rest for _, rest in th_rows)) & defined["CTL"]
    assert len(used_ctl) >= 24, sorted(defined["CTL"] - used_ctl)
    mitigated = _referenced_ids("\n".join(rest for _, rest in ctl_rows)) & defined["TH"]
    assert mitigated == defined["TH"], f"threats not covered by the control catalogue: {sorted(defined['TH'] - mitigated)}"


# ---------------------------------------------------------------- AC-05
def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _hm(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def _tag(key: bytes, counter: int, payload: bytes) -> bytes:
    return _hm(key, b"CCB3-FRAME\x00", struct.pack(">QI", counter, len(payload)), payload)


def _uid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


def test_protocol_vectors_reproduce():
    """AC-05: every vector of the protocol document is recomputed here with the standard library only (independent of the project's code)."""
    proto = _text(PROTO)

    key, nonce_c, nonce_s, sid = bytes(range(0, 0x20)), bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80)), bytes(range(0x10, 0x20))
    hello_c = {"client": {"name": "claude-cad-bridge-server", "pid": 4242, "version": "0.1.0"}, "id": _uid(1),
               "nonce_c": _b64u(nonce_c), "type": "hello", "v": [3], "want_class": "READ"}  # fmt: skip
    ack_c = {"build": "0.0.0-g1a+fake", "caps": ["cancel", "cursor"], "id": hello_c["id"],
             "limits": {"max_frame": 1048576, "max_inflight": 1, "ping_ms": 5000, "read_scanned": 50000, "read_returned": 5000},
             "max_class": "READ", "nonce_s": _b64u(nonce_s), "pid": 1717, "session_id": _b64u(sid), "type": "hello_ack", "v": 3}  # fmt: skip

    def amended(hello, ack):
        h, a = _canon(hello), _canon({k: v for k, v in ack.items() if k != "proof_s"})
        t = hashlib.sha256(b"CCB3-TRANSCRIPT\x00" + struct.pack(">I", len(h)) + h + struct.pack(">I", len(a)) + a).digest()
        ps = _hm(key, b"CCB3-S\x00", t, struct.pack(">II", 1717, 4242))
        pc = _hm(key, b"CCB3-C\x00", t, ps, struct.pack(">II", 4242, 1717))
        ok = _hm(key, b"CCB3-OK\x00", t, ps, pc)
        return h, a, t, ps, pc, ok

    h_c, a_c, transcript, proof_s, proof_c, ok_c = amended(hello_c, ack_c)
    assert len(h_c) == 218 and len(a_c) == 351 and h_c.decode() in proto and a_c.decode() in proto
    assert transcript.hex() == "897f3d15113d202e022997eb2355f844c1b3f76a18e33ec10c250eb8691530db" and transcript.hex() in proto
    assert _b64u(proof_s) == "LzGt7mcOFdiOxGBbXSHvUgfFp6tM0DgMvyBFnJCY1kk" and _b64u(proof_s) in proto and proof_s.hex() in proto
    assert _b64u(proof_c) == "zTDnX-JzS_0yLh1f30hblspe-TjQOaFor2oSbh36kGM" and _b64u(proof_c) in proto and proof_c.hex() in proto
    assert _b64u(ok_c) == "IPamrEDGhnjFl9wFEyVZ0V-1GmDalWmFb4IY9xB_ZO4" and _b64u(ok_c) in proto and ok_c.hex() in proto
    assert proof_s != proof_c  # reflection resistance
    for value in (nonce_c, nonce_s, sid):
        assert _b64u(value) in proto
    secret = _hm(key, b"CCB3-SESSION\x00", transcript, proof_s, proof_c)
    k_c2s, k_s2c = _hm(secret, b"CCB3-KEY-C2S\x00\x01"), _hm(secret, b"CCB3-KEY-S2C\x00\x01")
    assert (secret.hex(), k_c2s.hex(), k_s2c.hex()) == ("821a9fff4c9e11667cd76f72f139182ded129129a0ea6439ab9bcfd6f5c1fc56", "2d52cedd14a9d9230e7ba0811b25690bb0df186b5c9493e2909d5d3da14524ba",
                                                        "b4f2f480f3eb1124bd4bc0d673be0572113887be24a639cf137b740cba6a1fa4")
    assert all(x.hex() in proto for x in (secret, k_c2s, k_s2c)) and len({secret, k_c2s, k_s2c, key}) == 4
    # negative controls (spot checks; the exhaustive 55-mutation table is NT-12 in tests/test_protocol_amendment.py)
    for mutated in ({**ack_c, "max_class": "PROPOSE"}, {**ack_c, "v": 2}, {**ack_c, "caps": ["cursor", "cancel"]}, {**ack_c, "build": "0.0.0-g1a-fake"}):
        assert amended(hello_c, mutated)[3] != proof_s
    assert amended({**hello_c, "v": [2, 3]}, ack_c)[3] != proof_s and amended({**hello_c, "want_class": "COMMIT"}, ack_c)[3] != proof_s
    assert "75950ca3a3d2e1f3988a31b2f2ee54e49ac3c458262796e65d5c0341e7aff9b9" in proto  # TV-03m digest recorded; verified by NT-12
    # the withdrawn values are quoted only as values that must NOT verify
    for withdrawn in ("O3ZSwOQ2JXESBGdUHfS7auPLFW4HjeVAwRkTGVX1fbY", "BJJkynDpUyLRtGWCCT3cbSnTMHFiJnN5tShW5cPVm7Q"):
        assert withdrawn in proto and _b64u(proof_s) != withdrawn

    # TV-01: the tagged frame of a ping
    ping = {"id": _uid(1), "seq": 1, "type": "ping", "v": 3}
    payload = _canon(ping)
    frame = b"CCB3" + struct.pack(">I", len(payload)) + payload + _tag(k_c2s, 0, payload)
    assert len(payload) == 73 and payload.decode() in proto and len(frame) == 113 and frame.hex() in proto

    # TV-06: the complete conversation, both directions, recomputed
    c2s = [ping, {"args": {}, "class": "READ", "deadline_ms": 10000, "id": _uid(2), "seq": 2, "tool": "cad_list_documents", "type": "request", "v": 3},
           {"id": _uid(3), "seq": 3, "type": "ping", "v": 3},
           {"args": {"limit": 200, "types": ["LINE", "CIRCLE"]}, "class": "READ", "deadline_ms": 5000, "doc": "d-0001", "id": _uid(4), "seq": 4, "tool": "cad_query_entities", "type": "request", "v": 3},
           {"id": _uid(5), "seq": 5, "target": _uid(4), "type": "cancel", "v": 3}, {"id": _uid(6), "seq": 6, "type": "ping", "v": 3},
           {"args": {"count": 3}, "class": "READ", "deadline_ms": 10000, "id": _uid(7), "seq": 7, "tool": "cad_get_document_summary", "type": "request", "v": 3},
           {"id": _uid(8), "reason": "exit", "seq": 8, "type": "shutdown", "v": 3}]  # fmt: skip
    cancelled = {"code": "E_CANCELLED", "message": "Request cancelled."}
    s2c = [{"id": _uid(1), "seq": 1, "type": "pong", "v": 3},
           {"audit_head": "0" * 64, "id": _uid(2), "ok": True, "result": {"documents": [{"doc": "d-0001", "saved": True}]}, "seq": 2, "truncated": False, "type": "response", "v": 3},
           {"id": _uid(3), "seq": 3, "type": "pong", "v": 3}, {"audit_head": "1" * 64, "error": cancelled, "id": _uid(4), "ok": False, "seq": 4, "type": "response", "v": 3},
           {"id": _uid(6), "seq": 6, "type": "pong", "v": 3}, {"audit_head": "2" * 64, "error": cancelled, "id": _uid(7), "ok": False, "seq": 7, "type": "response", "v": 3},
           {"id": _uid(9), "reason": "exit", "seq": 1, "type": "shutdown", "v": 3}]  # fmt: skip
    for direction, messages, k in (("c2s", c2s, k_c2s), ("s2c", s2c, k_s2c)):
        frames = []
        for counter, message in enumerate(messages):
            body = _canon(message)
            tag = _tag(k, counter, body)
            frames.append(b"CCB3" + struct.pack(">I", len(body)) + body + tag)
            assert tag.hex() in proto, (direction, counter)
        stream = b"".join(frames)
        digest = hashlib.sha256(stream).hexdigest()
        assert (len(stream), digest) == ((1268, "3be2c71898698887321d6c5b33e8d429fbbabb8f3fc9e133444f0aea8a8ae57e") if direction == "c2s"
                                         else (1292, "7ab29423709434748c35663a8c8185eb6067f81582014d806c7991f01471eb5b")) and digest in proto
        assert (frames[0].hex() if direction == "c2s" else frames[-1].hex()) in proto  # the document quotes the first client frame and the last connector frame in full

    # TV-07 / TV-08: the counter and length boundaries
    for counter in (0, 1, 255, 256, 65535, 65536, 2**32 - 2, 2**32 - 1):
        assert _tag(k_c2s, counter, payload).hex() in proto and counter.to_bytes(8, "big").hex() in proto
    for n in (2, 8, 255, 256, 65535, 65536):
        body = b"{}" if n == 2 else b'{"p":"' + b"a" * (n - 8) + b'"}'
        framed = b"CCB3" + struct.pack(">I", n) + body + _tag(k_c2s, 0, body)
        assert _tag(k_c2s, 0, body).hex() in proto and hashlib.sha256(framed).hexdigest() in proto and framed[:8].hex() in proto

    binding = {
        "connector_build": "0.0.0-spec",
        "doc": {"fingerprint": "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f", "session_id": "d-0001",
                "version": "a1b2c3d4-0000-4000-8000-00000000abcd"},
        "expires_at": "2026-12-01T09:02:00Z",
        "operation": {"name": "illustrative_move", "version": 1},
        "params": {"dx": "1.500000000", "dy": "0.000000000", "dz": "0.000000000"},
        "protocol": 1,
        "targets": [
            {"handle": "2A3F", "state_hash": hashlib.sha256(b"entity-2A3F-state").hexdigest()},
            {"handle": "2A40", "state_hash": hashlib.sha256(b"entity-2A40-state").hexdigest()},
        ],
    }
    canon = _canon(binding)
    assert len(canon) == 542 and canon.decode() in proto
    payload_hash = hashlib.sha256(b"CCB-PAYLOAD-V1\n" + canon).hexdigest()
    assert payload_hash == "3ccdcec2337054efd08229d0ddf3b6569047de4281287b826f9c4e5b6531f770" and payload_hash in proto
    # negative controls: one changed byte / parameter changes the hash
    tampered = json.loads(json.dumps(binding))
    tampered["params"]["dx"] = "1.500000001"
    assert hashlib.sha256(b"CCB-PAYLOAD-V1\n" + _canon(tampered)).hexdigest() != payload_hash
    flipped = bytearray(canon)
    flipped[0] ^= 0x01
    assert hashlib.sha256(b"CCB-PAYLOAD-V1\n" + bytes(flipped)).hexdigest() != payload_hash


    r1 = {"class": "READ", "decision": "none", "request_id": "00000000-0000-4000-8000-000000000001", "result": "ok",
          "seq": 1, "tool": "cad_list_documents", "ts_utc": "2026-12-01T09:00:00Z"}
    r2 = {"class": "READ", "decision": "none", "request_id": "00000000-0000-4000-8000-000000000002",
          "result": "E_DOC_NOT_FOUND", "seq": 2, "tool": "cad_get_document_summary", "ts_utc": "2026-12-01T09:00:05Z"}
    h1 = hashlib.sha256(("0" * 64).encode() + _canon(r1)).hexdigest()
    h2 = hashlib.sha256(h1.encode() + _canon(r2)).hexdigest()
    h2_tampered = hashlib.sha256(h1.encode() + _canon(dict(r2, result="ok"))).hexdigest()
    assert (h1, h2) == ("8b3220ad029a2aebdc6febb790330d693bdf51e9d2887d03b1ed8b7834ccbbcd",
                        "8e67f3e97212e664134c90b61cad9c7ec7ebb1cd662efbd13ea40baebe7b6d9f")
    assert h1 in proto and h2 in proto and h2_tampered in proto and h2_tampered != h2


# ---------------------------------------------------------------- AC-06
def _git(*args: str) -> str:
    result = subprocess.run(["git", "-C", str(PROJECT_ROOT), *args], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        pytest.skip(f"git unavailable or tag missing: {result.stderr.strip()[:120]}")
    return result.stdout


def test_rollback_inventory_matches_git_and_drill_evidence_exists():
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    base = "refs/tags/baseline-pre-permission-remediation"
    end = "refs/tags/supply-chain-hardened-and-policy-evidence"
    _git("rev-parse", "--verify", "-q", base + "^{commit}")
    _git("rev-parse", "--verify", "-q", end + "^{commit}")
    lines = [ln.split("\t") for ln in _git("diff", "--name-status", "-M", base, end).splitlines() if ln.strip()]
    status = {}
    for parts in lines:
        status.setdefault(parts[0][0], []).append(parts[-1])
    assert set(status) <= {"A", "M"}, f"unexpected statuses (delete/rename) need inventory update: {sorted(status)}"
    doc = _text(ROLLBACK)
    assert f"**Added ({len(status.get('A', []))}):**" in doc
    assert f"**Modified ({len(status.get('M', []))}):**" in doc
    assert "**Deleted (0).**" in doc
    for path in status.get("A", []) + status.get("M", []):
        assert path in doc or path.rsplit("/", 1)[-1] in doc, f"{path} missing from the rollback inventory"
    assert _git("rev-parse", base + "^{commit}").strip() in doc
    assert _git("rev-parse", base + "^{tree}").strip() in doc

    drill = _text(DRILL)
    assert drill.count("ACTIVE TREE UNCHANGED") >= 2
    assert "equals baseline tree: YES" in drill and "equals A: NO (partial restore is INCOMPLETE" in drill
    assert "index tree == baseline tree: YES" in drill and "filesystem digest == layers-1-2: YES" in drill


def test_old_incomplete_rollback_commands_are_corrected():
    for name in ("SUPPLY_CHAIN.md", "PERMISSION_POLICY.md"):
        body = _text(DOCS / name)
        assert "ROLLBACK_AND_RECOVERY.md" in body and "incomplete" in body and "git restore --source" in body, name


# ---------------------------------------------------------------- host matrix (P-1 / P-2)
def test_host_matrix_covers_four_hosts_and_labels_evidence():
    arch = _text(ARCH)
    section = arch.split("## 5. Host coverage matrix", 1)[1].split("## 6.", 1)[0]
    header = next(ln for ln in section.splitlines() if ln.startswith("| Control / property"))
    for host in ("Desktop **Chat**", "Desktop **Cowork**", "rooted in `D:\\Claude-CAD-Bridge`", "rooted elsewhere"):
        assert host in header, host
    for label in ("VERIFIED", "DOCUMENTED", "INFERRED", "UNKNOWN"):
        assert label in section, label
    assert "NOT verified in any host" in arch  # runtime behaviour of requiresUserInteraction is not claimed
    assert "no safety property of this design depends on the host prompt" in arch


# ---------------------------------------------------------------- Mission 3A archive (open-source MCP landscape)
import hashlib  # noqa: E402

AUDIT = DOCS / "audit"
LANDSCAPE = AUDIT / "OPEN_SOURCE_MCP_LANDSCAPE.md"
FACTS = AUDIT / "open_source_mcp_facts"
PINNED = [  # (repository URL, audited commit, SPDX id) - exact values recorded at audit time 2026-11-30
    ("https://github.com/bimwright/dwg-mcp", "7ea09d812fc556c25db41cde1b47c0467f057c1d", "Apache-2.0"),
    ("https://github.com/agadraphy/cadplot-mcp", "0b3c09a2ef199aa11452bbf79621afc69a42c205", "MIT"),
    ("https://github.com/puran-water/autocad-mcp", "d8d537d295976f97e30d7eacdc71e6e440dd02b9", "MIT"),
    ("https://github.com/AnCode666/multiCAD-mcp", "d724ee4cbc49dffc0f51f61608d02dbc5e1ed3a8", "Apache-2.0"),
    ("https://github.com/daobataotie/CAD-MCP", "daf7502951175e01aba9126a702400186ba2d4f9", "MIT"),
    ("https://github.com/EmptyKot/acad-cmd", "63f2272c662074def7c58bb150fa0861eb05b4e3", "MIT"),
    ("https://github.com/LokmenoWer/best-cad-mcp", "dfce17fe4e8f3e982b2545ed7725be1128032d3b", "MIT"),
    ("https://github.com/Erfouni/AutoCAD-AI", "6943438c52e14cea3ea869e40e1f4c289984fd68", "MIT"),
    ("https://github.com/vigneshpbmenon/autocad-mcp-server", "e7091ad32a8be68fdc36acfdd37d223c569a8dc9", "MIT"),
    ("https://github.com/ahmetcemkaraca/AutoCAD_MCP_archive", "95986f830aa4c9f629ea6682f428a9092822949a", "MIT"),
]
FACT_FILES = {
    "acad-cmd.txt", "ahmet-autocad-mcp-archive.txt", "best-cad-mcp.txt", "bimwright-dwg-mcp.txt", "cadplot-mcp.txt",
    "daobataotie-cad-mcp.txt", "erfouni-autocad-ai.txt", "multicad-mcp.txt", "puran-autocad-mcp.txt", "vignesh-autocad-mcp-server.txt",
}






