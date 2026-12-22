"""G1A.1: negative tests NT-01 ... NT-26 for the KG-1 amendment (docs/G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md, owner decisions D1-D4).

Every test proves that changing a negotiated handshake parameter (or confusing roles/versions/domains) can no longer yield an
authenticated session. Everything runs against the in-memory fake peer; nothing here is a transport.
"Requirement:" / "Threat:" lines are parsed by tests/test_protocol_traceability.py.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import re
import struct

import pytest
from protocol_support import CLIENT_PID, CONNECTOR_PID, KEY, PEER, DetRng, FakeClock, Harness, Spies, auth_message, hello_message, make_connector, parse, proofs_for, raw_handshake, uuid  # fmt: skip

from claude_cad_bridge.ipc_protocol.canonical import b64u_encode, canonical_bytes
from claude_cad_bridge.ipc_protocol.client import ClientSession
from claude_cad_bridge.ipc_protocol.errors import ProtocolError
from claude_cad_bridge.ipc_protocol.framing import LABEL_FRAME, encode_frame
from claude_cad_bridge.ipc_protocol.handshake import LABEL_C, LABEL_KEY_C2S, LABEL_KEY_S2C, LABEL_OK, LABEL_S, LABEL_SESSION, LABEL_TRANSCRIPT, ok_proof, proof_c, proof_s, transcript_hash

# ---- the vector inputs (identical to docs/audit/kg1_amendment_evidence/kg1_reference.py) --------------------------------------------
NC, NS, SID = bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80)), bytes(range(0x10, 0x20))
HELLO = {"client": {"name": "claude-cad-bridge-server", "pid": CLIENT_PID, "version": "0.1.0"}, "id": "00000000-0000-4000-8000-000000000001",
         "nonce_c": b64u_encode(NC), "type": "hello", "v": [3], "want_class": "READ"}  # fmt: skip
ACK = {"build": "0.0.0-g1a+fake", "caps": ["cancel", "cursor"], "id": HELLO["id"],
       "limits": {"max_frame": 1048576, "max_inflight": 1, "ping_ms": 5000, "read_scanned": 50000, "read_returned": 5000},
       "max_class": "READ", "nonce_s": b64u_encode(NS), "pid": CONNECTOR_PID, "session_id": b64u_encode(SID), "type": "hello_ack", "v": 3}  # fmt: skip
TABLE_DIGEST = "75950ca3a3d2e1f3988a31b2f2ee54e49ac3c458262796e65d5c0341e7aff9b9"  # CCB-IPC/3 labels; also reproduced by the independent R2 scratch model (pma2_model.py)


def v2(hello, ack):
    transcript = transcript_hash(hello, ack)
    ps = proof_s(KEY, transcript, CONNECTOR_PID, CLIENT_PID)
    pc = proof_c(KEY, transcript, ps, CLIENT_PID, CONNECTOR_PID)
    return transcript, ps, pc, ok_proof(KEY, transcript, ps, pc)


def v1_withdrawn(hello, ack):
    """The WITHDRAWN version-1 construction (nonces, session id and pids only) - kept here ONLY to measure and to refuse it."""
    nc, ns, sid = (base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)) for x in (hello["nonce_c"], ack["nonce_s"], ack["session_id"]))
    pid_cl, pid_co = hello["client"]["pid"], ack["pid"]
    ps = hmac.new(KEY, b"CCB1-S\x00" + nc + ns + sid + struct.pack(">II", pid_co, pid_cl), hashlib.sha256).digest()
    pc = hmac.new(KEY, b"CCB1-C\x00" + ns + nc + sid + struct.pack(">II", pid_cl, pid_co), hashlib.sha256).digest()
    return ps, pc


def _leaves(obj, path=()):
    if isinstance(obj, dict):
        for k in obj:
            yield from _leaves(obj[k], path + (k,))
    elif isinstance(obj, list):
        for i in range(len(obj)):
            yield from _leaves(obj[i], path + (i,))
    else:
        yield path


def _get(obj, path):
    for p in path:
        obj = obj[p]
    return obj


def _containers(o, path=()):
    if isinstance(o, dict):
        yield path, o
        for k in o:
            yield from _containers(o[k], path + (k,))
    elif isinstance(o, list):
        yield path, o
        for i in range(len(o)):
            yield from _containers(o[i], path + (i,))


def mutations(root_name, obj):
    """Every leaf changed, every member removed, an unknown member added, array elements added/removed/reordered (same order as the evidence script)."""
    for path in _leaves(obj):
        value = _get(obj, path)
        clone = copy.deepcopy(obj)
        parent = _get(clone, path[:-1]) if len(path) > 1 else clone
        if isinstance(value, bool):
            continue
        parent[path[-1]] = value + 1 if isinstance(value, int) else ("Q" if value[:1] != "Q" else "R") + value[1:]
        yield f"{root_name}.{'.'.join(map(str, path))} changed", clone
    for path, container in _containers(obj):
        label = f"{root_name}.{'.'.join(map(str, path)) or '<root>'}"
        if isinstance(container, dict):
            for k in list(container):
                clone = copy.deepcopy(obj)
                del (_get(clone, path) if path else clone)[k]
                yield f"{label}.{k} removed", clone
            clone = copy.deepcopy(obj)
            (_get(clone, path) if path else clone)["zz_unknown"] = 1
            yield f"{label} + unknown field", clone
        else:
            clone = copy.deepcopy(obj)
            (_get(clone, path) if path else clone).append("cursor" if label.endswith("caps") else 1)
            yield f"{label} + element", clone
            if len(container) > 1:
                clone = copy.deepcopy(obj)
                _get(clone, path).reverse()
                yield f"{label} reordered", clone
                clone = copy.deepcopy(obj)
                _get(clone, path).pop()
                yield f"{label} - element", clone


# --------------------------------------------------------------------------- NT-12: completeness of the binding
def test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs():
    """Requirement: NT-12, TV-03, TV-03m, AM-1, KG-1. Threat: ANY change of any negotiated handshake parameter going unnoticed (the defect the amendment closes)."""
    transcript, ps, pc, ok = v2(HELLO, ACK)
    v1s, v1c = v1_withdrawn(HELLO, ACK)
    lines, v2_detected, v1_detected, total = [], 0, 0, 0
    for root, obj in (("hello", HELLO), ("hello_ack", ACK)):
        for desc, mutated in mutations(root, obj):
            hello_m, ack_m = (mutated, ACK) if root == "hello" else (HELLO, mutated)
            total += 1
            tm, psm, pcm, okm = v2(hello_m, ack_m)
            d2 = psm != ps and pcm != pc and okm != ok and tm != transcript
            try:
                v1sm, v1cm = v1_withdrawn(hello_m, ack_m)
                d1 = v1sm != v1s or v1cm != v1c
            except Exception:  # the withdrawn verifier cannot even be evaluated -> it would reject
                d1 = True
            v2_detected += d2
            v1_detected += d1
            lines.append(f"{total:02d}|{desc}|{b64u_encode(psm)}|{'v2:detected' if d2 else 'v2:MISSED'}|{'v1:detected' if d1 else 'v1:UNDETECTED'}")
    assert (total, v2_detected) == (55, 55), "the amended proofs must detect every mutation"
    assert v1_detected == 11, "the withdrawn construction detected only the nonce/session/pid mutations (the KG-1 defect)"
    assert hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest() == TABLE_DIGEST


def _handshake_with_tampering(root: str, mutated: dict | None):
    """Run the real client against the real connector session with ONE object replaced in transit; returns (harness, client error code or None, connector refused)."""
    h = Harness()
    frame = h.client.start()
    hello = parse(frame)[0]
    if root == "hello":
        out = h.send(encode_frame(mutated if mutated is not None else hello))
        if not out:
            return h, None, True  # the connector refused the tampered hello (schema / version / identity): nothing was relayed
        ack_frame = out
    else:
        ack = parse(h.send(frame))[0]
        ack_frame = encode_frame(mutated if mutated is not None else ack)
    try:
        h.client.receive(ack_frame)
    except ProtocolError as err:
        return h, err.code, False
    return h, None, False


def _live_objects():
    h = Harness()
    frame = h.client.start()
    return parse(frame)[0], parse(h.send(frame))[0]


def test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated():
    """Requirement: NT-10, NT-11, NT-12, NT-17, NT-18, AM-1. Threat: in-transit modification of hello or hello_ack (any member changed, removed or added)."""
    hello, ack = _live_objects()
    cases = [("hello", m) for _, m in mutations("hello", hello)] + [("hello_ack", m) for _, m in mutations("hello_ack", ack)]
    assert len(cases) >= 55
    codes = set()
    for root, mutated in cases:
        h, client_error, refused = _handshake_with_tampering("hello" if root == "hello" else "ack", mutated)
        codes.add(client_error or "connector-refused")
        assert refused or client_error is not None, (root, mutated)
        assert h.client.state != "READY" and h.session.state != "READY" and h.session.handled_requests == 0
    assert "E_AUTH" in codes, codes


@pytest.mark.parametrize(("name", "root", "mutate", "allowed"), [
    ("NT-01 hello.v gains an element", "hello", lambda m: m.__setitem__("v", [2, 3]), {"E_AUTH"}),
    ("NT-01 hello.v replaced by an unsupported list", "hello", lambda m: m.__setitem__("v", [2]), {None}),
    ("NT-02 hello.want_class raised", "hello", lambda m: m.__setitem__("want_class", "COMMIT"), {"E_AUTH"}),
    ("NT-03 hello.client.name", "hello", lambda m: m["client"].__setitem__("name", "evil"), {"E_AUTH"}),
    ("NT-03 hello.client.version", "hello", lambda m: m["client"].__setitem__("version", "9.9.9"), {"E_AUTH"}),
    ("NT-04 hello.id changed", "hello", lambda m: m.__setitem__("id", uuid(999)), {"E_AUTH", "E_VERSION_UNSUPPORTED"}),
    ("NT-04 hello_ack.id changed", "ack", lambda m: m.__setitem__("id", uuid(999)), {"E_AUTH", "E_VERSION_UNSUPPORTED"}),
    ("NT-05 hello.nonce_c replaced", "hello", lambda m: m.__setitem__("nonce_c", b64u_encode(bytes([9]) * 32)), {"E_AUTH"}),
    ("NT-05 hello_ack.nonce_s replaced", "ack", lambda m: m.__setitem__("nonce_s", b64u_encode(bytes([9]) * 32)), {"E_AUTH"}),
    ("NT-05 hello_ack.session_id replaced", "ack", lambda m: m.__setitem__("session_id", b64u_encode(bytes([9]) * 16)), {"E_AUTH"}),
    ("NT-06 hello_ack.max_class raised", "ack", lambda m: m.__setitem__("max_class", "PROPOSE"), {"E_AUTH"}),
    ("NT-07 limits.max_frame", "ack", lambda m: m["limits"].__setitem__("max_frame", 2048), {"E_AUTH"}),
    ("NT-07 limits.max_inflight", "ack", lambda m: m["limits"].__setitem__("max_inflight", 1) or m["limits"].pop("max_inflight"), {"E_SCHEMA"}),
    ("NT-07 limits.ping_ms", "ack", lambda m: m["limits"].__setitem__("ping_ms", 5001), {"E_AUTH"}),
    ("NT-07 limits.read_scanned", "ack", lambda m: m["limits"].__setitem__("read_scanned", 49999), {"E_AUTH"}),
    ("NT-07 limits.read_returned", "ack", lambda m: m["limits"].__setitem__("read_returned", 4999), {"E_AUTH"}),
    ("NT-08 caps reordered", "ack", lambda m: m["caps"].reverse(), {"E_AUTH"}),
    ("NT-08 caps element removed", "ack", lambda m: m["caps"].pop(), {"E_AUTH"}),
    ("NT-08 caps emptied", "ack", lambda m: m.__setitem__("caps", []), {"E_AUTH"}),
    ("NT-08 caps element duplicated", "ack", lambda m: m["caps"].append("cancel"), {"E_AUTH"}),
    ("NT-09 hello_ack.build", "ack", lambda m: m.__setitem__("build", "evil-1.0"), {"E_AUTH"}),
    ("NT-09 hello_ack.pid", "ack", lambda m: m.__setitem__("pid", 31337), {"E_CONNECTOR_UNAVAILABLE"}),
    ("NT-09 hello_ack.v", "ack", lambda m: m.__setitem__("v", 2), {"E_VERSION_UNSUPPORTED"}),
    ("NT-09 hello_ack.type", "ack", lambda m: m.__setitem__("type", "hello"), {"E_SCHEMA"}),
    ("NT-10 hello_ack member removed", "ack", lambda m: m.pop("build"), {"E_SCHEMA"}),
    ("NT-10 hello member removed", "hello", lambda m: m.pop("want_class"), {None}),
    ("NT-11 hello_ack unknown member", "ack", lambda m: m.__setitem__("extension", 1), {"E_SCHEMA"}),
    ("NT-11 hello unknown member", "hello", lambda m: m.__setitem__("extension", 1), {None}),
])  # fmt: skip
def test_nt01_to_nt11_targeted_in_transit_changes_are_detected(name, root, mutate, allowed):
    """Requirement: NT-01, NT-02, NT-03, NT-04, NT-05, NT-06, NT-07, NT-08, NT-09, NT-10, NT-11, NT-17, AM-1. Threat: substitution of a single negotiated parameter (version list, class, identity, ids, nonces, ceiling, limits, capabilities, build)."""
    hello, ack = _live_objects()
    target = copy.deepcopy(hello if root == "hello" else ack)
    mutate(target)
    h, client_error, refused = _handshake_with_tampering(root, target)
    outcome = None if refused else client_error
    assert outcome in allowed, (name, client_error, refused)
    assert h.client.state != "READY" and h.session.state != "READY" and h.session.handled_requests == 0
    if root == "ack" and client_error:
        assert h.client.state == "CLOSED"  # the client never sent `auth`: the connector is still waiting
        assert h.session.state == "AWAIT_AUTH"


def test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted():
    """Requirement: NT-06, NT-17, KG-1, C12. Threat: relying on the client's own sanity bounds instead of the cryptographic binding."""
    _, ack = _live_objects()
    forged = copy.deepcopy(ack)
    forged["max_class"] = "COMMIT"
    h, client_error, _ = _handshake_with_tampering("ack", forged)
    assert client_error == "E_AUTH", "E_CLASS_FORBIDDEN (the bound) would mean the proof did not catch it"


def test_nt18_a_naive_client_cannot_be_authenticated_to_the_connector_after_a_hello_rewrite():
    """Requirement: NT-18, AM-1. Threat: in-path rewrite of hello towards the connector while the client (e.g. a buggy one) skips the proof_s check."""
    h = Harness()
    frame = h.client.start()
    hello = parse(frame)[0]
    tampered = copy.deepcopy(hello)
    tampered["client"]["name"] = "evil"
    ack = parse(h.send(encode_frame(tampered)))[0]  # the connector built its ack for the tampered hello
    transcript = transcript_hash(hello, ack)  # the client's own view (original hello)
    ps = proof_s(KEY, transcript, CONNECTOR_PID, CLIENT_PID)  # the naive client does not check proof_s but derives its proofs honestly
    pc = proof_c(KEY, transcript, ps, CLIENT_PID, CONNECTOR_PID)
    assert h.send(encode_frame(auth_message(ack, pc))) == b"" and h.session.close_code == "E_AUTH" and h.session.handled_requests == 0


# --------------------------------------------------------------------------- roles, domains, versions
@pytest.mark.parametrize("variant", ["label_s_for_c", "no_proof_s_inside", "pid_order_swapped", "other_transcript", "ok_label", "v1_withdrawn"])
def test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected(variant):
    """Requirement: NT-13, NT-14, NT-15, AM-1, AM-4, E_AUTH. Threat: reflection, label/role confusion, pid-order confusion, replay of the withdrawn construction."""
    h = Harness()
    hello = hello_message(bytes([7]) * 32)
    ack = parse(h.send(encode_frame(hello)))[0]
    transcript, ps, pc, ok = v2(hello, ack)
    u = lambda n: struct.pack(">I", n)  # noqa: E731
    forged = {
        "label_s_for_c": hmac.new(KEY, LABEL_S + transcript + ps + u(CLIENT_PID) + u(CONNECTOR_PID), hashlib.sha256).digest(),
        "no_proof_s_inside": hmac.new(KEY, LABEL_C + transcript + u(CLIENT_PID) + u(CONNECTOR_PID), hashlib.sha256).digest(),
        "pid_order_swapped": hmac.new(KEY, LABEL_C + transcript + ps + u(CONNECTOR_PID) + u(CLIENT_PID), hashlib.sha256).digest(),
        "other_transcript": proof_c(KEY, hashlib.sha256(b"x").digest(), ps, CLIENT_PID, CONNECTOR_PID),
        "ok_label": hmac.new(KEY, LABEL_OK + transcript + ps + pc, hashlib.sha256).digest(),
        "v1_withdrawn": v1_withdrawn(hello, ack)[1],
    }[variant]
    assert forged != pc
    assert h.send(encode_frame(auth_message(ack, forged))) == b"" and h.session.close_code == "E_AUTH" and h.session.handled_requests == 0


def test_nt16_downgrade_to_the_withdrawn_version_has_no_path():
    """Requirement: NT-16, AM-2, AM-3, E_VERSION_UNSUPPORTED, E_BAD_FRAME. Threat: forcing both sides back to the unbound version-1 handshake."""
    for offered in ((1,), (2,), (1, 1), (1, 2), ()):
        h = Harness()
        h.client = ClientSession(KEY, CLIENT_PID, h.clock, DetRng(b"x"), expected_connector_pid=CONNECTOR_PID, offered=offered or (0,))
        assert h.send(h.client.start()) == b"" and h.session.close_code in ("E_VERSION_UNSUPPORTED",)
    for magic in (b"CCB1", b"CCB2"):  # a frame of a withdrawn version is refused at the first four bytes
        pre = Harness()
        assert pre.send(magic + b"\x00\x00\x00\x02{}") == b"" and pre.session.close_code == "E_BAD_FRAME"
    for withdrawn in (1, 2):
        h = Harness()
        frame = h.client.start()
        ack = parse(h.send(frame))[0]
        ack["v"] = withdrawn
        with pytest.raises(ProtocolError) as err:
            h.client.receive(encode_frame(ack))
        assert err.value.code == "E_VERSION_UNSUPPORTED"


@pytest.mark.parametrize("variant", ["wrong_ok_proof", "other_session_ok_proof", "same_proofs_other_transcript", "ok_proof_missing", "forged_without_connector"])
def test_nt20_a_forged_auth_ok_never_makes_the_client_ready(variant):
    """Requirement: NT-20, AM-5, E_AUTH, E_SCHEMA. Threat: an in-path peer fabricating the connector's confirmation (so the client trusts an endpoint that never accepted its proof)."""
    h = Harness()
    frame = h.client.start()
    hello = parse(frame)[0]
    ack = parse(h.send(frame))[0]
    out, _ = h.client.receive(encode_frame(ack))
    real = parse(h.send(out))[0]
    _, ps, pc, _ = proofs_for(hello, ack)
    fake = {"audit_head": "0" * 64, "id": real["id"], "type": "auth_ok"}
    if variant == "wrong_ok_proof":
        fake["ok_proof"] = b64u_encode(bytes(32))
    elif variant == "other_session_ok_proof":
        fake["ok_proof"] = b64u_encode(ok_proof(KEY, transcript_hash(hello_message(bytes(32)), {"x": 1}), bytes(32), bytes(32)))
    elif variant == "same_proofs_other_transcript":  # a confirmation that does not bind THIS transcript must be refused even with the right proof_s/proof_c
        fake["ok_proof"] = b64u_encode(ok_proof(KEY, hashlib.sha256(b"another handshake").digest(), ps, pc))
    elif variant == "forged_without_connector":
        fake["ok_proof"] = b64u_encode(hashlib.sha256(b"guess").digest())
    with pytest.raises(ProtocolError) as err:
        h.client.receive(encode_frame(fake))
    assert err.value.code in ("E_AUTH", "E_SCHEMA") and h.client.state == "CLOSED"
    good = Harness()
    good.handshake()
    assert good.client.state == "READY", "control: the genuine confirmation is accepted"


def test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object():
    """Requirement: NT-21, AM-6, TV-03. Threat: needless fragility - equivalent encodings must not break the handshake (and must not change the transcript)."""
    h = Harness()
    frame = h.client.start()
    hello = parse(frame)[0]
    reencoded = ("{\n  " + ",\n  ".join(f'"{k}": ' + __import__("json").dumps(hello[k], separators=(", ", ": ")) for k in reversed(list(hello))) + "\n}").encode()
    ack_bytes = h.send(b"CCB3" + len(reencoded).to_bytes(4, "big") + reencoded)
    out, _ = h.client.receive(ack_bytes)
    _, events = h.client.receive(h.send(out))
    assert ("ready",) in events and h.session.state == "READY"


def test_nt22_a_non_conformant_canonical_writer_fails_closed():
    """Requirement: NT-22, AM-6, E_AUTH. Threat: cross-language canonicalisation drift (e.g. an encoder that escapes '+') - must fail closed, never weaken the proof."""
    h = Harness(build="0.0.0-g1a+fake")
    frame = h.client.start()
    hello = parse(frame)[0]
    ack = parse(h.send(frame))[0]
    assert "+" in ack["build"]

    def bad_transcript() -> bytes:
        hc = canonical_bytes(hello).replace(b"+", b"\\u002b")
        ac = canonical_bytes({k: v for k, v in ack.items() if k != "proof_s"}).replace(b"+", b"\\u002b")
        return hashlib.sha256(b"CCB3-TRANSCRIPT\x00" + struct.pack(">I", len(hc)) + hc + struct.pack(">I", len(ac)) + ac).digest()

    assert bad_transcript() != transcript_hash(hello, ack), "the vector contains a '+' precisely to expose such a writer"
    drifted = copy.deepcopy(ack)
    drifted["proof_s"] = b64u_encode(proof_s(KEY, bad_transcript(), CONNECTOR_PID, CLIENT_PID))
    with pytest.raises(ProtocolError) as err:
        h.client.receive(encode_frame(drifted))
    assert err.value.code == "E_AUTH"


@pytest.mark.parametrize("proof", ["A" * 42, "A" * 44, "*" * 43, "A" * 42 + "B", ""])
def test_nt24_malformed_proofs_are_schema_errors_before_any_comparison(proof):
    """Requirement: NT-24, AM-4, E_SCHEMA. Threat: malformed, truncated, padded or non-canonical proof encodings reaching the comparison."""
    h = Harness()
    hello = hello_message(bytes([8]) * 32)
    ack = parse(h.send(encode_frame(hello)))[0]
    out = h.send(encode_frame({"id": uuid(2), "proof_c": proof, "session_id": ack["session_id"], "type": "auth"}))
    assert out == b"" and h.session.close_code == "E_SCHEMA" and h.session.state == "CLOSED"


def test_nt25_proof_comparison_is_constant_time_by_construction():
    """Requirement: NT-25, E_AUTH. Threat: timing oracle on proof comparison (static check; timing itself is NOT measured here - register item OE-2)."""
    from claude_cad_bridge.ipc_protocol import client as client_module
    from claude_cad_bridge.ipc_protocol import handshake as handshake_module
    from claude_cad_bridge.ipc_protocol import session as session_module

    body = open(handshake_module.__file__, encoding="utf-8").read()
    assert body.count("hmac.compare_digest(expected, received)") == 2, "both branches of proofs_equal use the constant-time primitive"
    for module in (client_module, session_module, handshake_module):
        for number, line in enumerate(open(module.__file__, encoding="utf-8").read().splitlines(), 1):
            code = line.split("#", 1)[0]
            if 'key != "proof_s"' in code:  # member-name filter inside the transcript construction, not a comparison of proof values
                continue
            if re.search(r"proof|ok_proof", code) and re.search(r"(?<![=!<>])(==|!=)(?!=)", code):
                pytest.fail(f"{module.__name__}:{number} compares a proof with ==/!=: {line.strip()}")


def test_nt19_a_recorded_amended_handshake_cannot_be_replayed():
    """Requirement: NT-19, PT-18, E_AUTH. Threat: replay of a captured complete version-2 handshake (fresh nonces change the transcript)."""
    h1 = Harness()
    h1.handshake()
    hello_bytes, auth_bytes = h1.recorded[0], h1.recorded[1]
    h2 = Harness(seed=b"restarted")
    assert parse(h2.send(hello_bytes))[0]["type"] == "hello_ack"
    assert h2.send(auth_bytes) == b"" and h2.session.close_code == "E_AUTH" and h2.session.handled_requests == 0


def test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one():
    """Requirement: NT-23, E_AUTH. Threat: session splicing (valid proof, other session id)."""
    h = Harness()
    hello = hello_message(bytes([5]) * 32)
    ack = parse(h.send(encode_frame(hello)))[0]
    pc = proofs_for(hello, ack)[2]
    bad = auth_message(ack, pc)
    bad["session_id"] = b64u_encode(bytes([1]) * 16)
    assert h.send(encode_frame(bad)) == b"" and h.session.close_code == "E_AUTH"


def test_nt26_the_key_is_used_with_four_distinct_labels_only():
    """Requirement: NT-26, AM-1. Threat: domain separation erosion (a label reused or shortened); the mutation-sensitivity run itself is recorded in the G1A.1 report."""
    labels = {LABEL_S, LABEL_C, LABEL_OK}
    assert len(labels) == 3 and all(label.startswith(b"CCB3-") and label.endswith(b"\x00") for label in labels)
    register = [LABEL_TRANSCRIPT, LABEL_S, LABEL_C, LABEL_OK, LABEL_SESSION, LABEL_KEY_C2S, LABEL_KEY_S2C, LABEL_FRAME]  # the whole N-5 label register
    assert len(set(register)) == 8 and all(label.startswith(b"CCB3-") and label.endswith(b"\x00") for label in register)
    assert not any(a != b and b.startswith(a) for a in register for b in register), "no label is a prefix of another"
    transcript = transcript_hash(HELLO, ACK)
    ps = proof_s(KEY, transcript, CONNECTOR_PID, CLIENT_PID)
    pc = proof_c(KEY, transcript, ps, CLIENT_PID, CONNECTOR_PID)
    assert len({ps, pc, ok_proof(KEY, transcript, ps, pc), transcript}) == 4
    spies, clock = Spies(), FakeClock()
    assert make_connector(clock, DetRng(b"z"), spies).enabled and raw_handshake(Harness())[0]["type"] == "hello_ack"
