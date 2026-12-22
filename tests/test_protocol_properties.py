"""G1A tests: audit hash chain, client-side verification, sanitisers and seeded fuzz/property checks (fake peer, no transport).

"Requirement:" / "Threat:" lines are parsed by tests/test_protocol_traceability.py. All randomness is seeded (reproducible).
"""
from __future__ import annotations

import json
import random

import pytest
from protocol_support import CLIENT_PID, CONNECTOR_PID, KEY, DetRng, Harness, hello_message, parse, parse_tagged, ping, raw_handshake, request, uuid  # fmt: skip

from claude_cad_bridge.ipc_protocol.audit import GENESIS, AuditChain, verify_lines
from claude_cad_bridge.ipc_protocol.canonical import b64u_encode, canonical_bytes, decode_message
from claude_cad_bridge.ipc_protocol.errors import MESSAGES, ProtocolError
from claude_cad_bridge.ipc_protocol.framing import MAGIC, FrameDecoder, encode_frame, seal_payload
from claude_cad_bridge.ipc_protocol.handshake import proof_s, transcript_hash
from claude_cad_bridge.ipc_protocol.messages import validate
from claude_cad_bridge.ipc_protocol.results import finite_or_none, sanitize_text

TS = "2026-12-01T09:00:00Z"
R1 = {"class": "READ", "decision": "none", "request_id": "00000000-0000-4000-8000-000000000001", "result": "ok", "tool": "cad_list_documents", "ts_utc": TS}
R2 = {"class": "READ", "decision": "none", "request_id": "00000000-0000-4000-8000-000000000002", "result": "E_DOC_NOT_FOUND", "tool": "cad_get_document_summary",
      "ts_utc": "2026-12-01T09:00:05Z"}  # fmt: skip


def chain_of(n: int) -> AuditChain:
    chain = AuditChain()
    for i in range(n):
        chain.append(type="begin", ts_utc=TS, request_id=uuid(i + 1), tool="cad_list_documents", result="ok", duration_ms=i)
    return chain


# --------------------------------------------------------------------------- audit chain (AC-40 .. AC-45, TV-04)
def test_tv04_chain_vectors_and_a_clean_chain_verifies():
    """Requirement: AC-41, TV-04, PT-33, CTL-19. Threat: undetectable modification of audit history."""
    chain = AuditChain()
    chain.append(**R1)
    chain.append(**R2)
    assert chain.records[0]["hash"] == "8b3220ad029a2aebdc6febb790330d693bdf51e9d2887d03b1ed8b7834ccbbcd"
    assert chain.records[1]["hash"] == "8e67f3e97212e664134c90b61cad9c7ec7ebb1cd662efbd13ea40baebe7b6d9f"
    edited = AuditChain()
    edited.append(**R1)
    edited.append(**{**R2, "result": "ok"})
    assert edited.records[1]["hash"] == "b878fa9e0e32681dcc84cac213219a6ff0873b880dc4e6f228a0827ed667c8e1" != chain.records[1]["hash"]
    result = verify_lines(chain.lines())
    assert result.ok and result.count == 2 and result.head == chain.head and chain.records[0]["prev_hash"] == GENESIS
    assert verify_lines([]).ok


def lines_after(mutate, n: int = 6):
    lines = chain_of(n).lines()
    mutate(lines)
    return lines


@pytest.mark.parametrize(("name", "mutate", "bad_index"), [
    ("edit a field", lambda ls: ls.__setitem__(2, ls[2].replace('"ok"', '"E_INTERNAL"')), 2),
    ("edit the first record", lambda ls: ls.__setitem__(0, ls[0].replace('"duration_ms":0', '"duration_ms":9')), 0),
    ("delete a middle record", lambda ls: ls.pop(2), 2),
    ("delete the first record", lambda ls: ls.pop(0), 0),
    ("swap two records", lambda ls: ls.insert(2, ls.pop(3)), 2),
    ("duplicate a record", lambda ls: ls.insert(3, ls[2]), 3),
    ("forged insertion", lambda ls: ls.insert(3, canonical_bytes({"seq": 4, "ts_utc": TS, "type": "begin", "prev_hash": "0" * 64, "hash": "1" * 64}).decode()), 3),
    ("re-formatted (non-canonical) line", lambda ls: ls.__setitem__(1, json.dumps(json.loads(ls[1]), indent=1)), 1),
    ("unknown field added", lambda ls: ls.__setitem__(1, ls[1].replace('"hash"', '"title":"secret","hash"')), 1),
    ("garbage line", lambda ls: ls.__setitem__(4, "not json"), 4),
])  # fmt: skip
def test_audit_tamper_detection_pinpoints_the_first_bad_record(name, mutate, bad_index):
    """Requirement: AC-41, CTL-19. Threat: audit tampering (edit, delete, reorder, forge, duplicate, reformat) by a same-user process."""
    result = verify_lines(lines_after(mutate))
    assert not result.ok and result.index == bad_index, (name, result)


def test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it():
    """Requirement: AC-41, AC-42, CTL-20, PROTOCOL 11. Threat: truncating the tail of the log to hide recent activity."""
    h = Harness()
    h.handshake()
    for _ in range(3):
        h.call("cad_list_documents")
    lines = h.connector.audit.lines()
    assert verify_lines(lines, observed_heads=tuple(h.client.observed_heads)).ok
    truncated = lines[:-4]
    assert verify_lines(truncated).ok, "an unsealed truncated log is a valid prefix: truncation alone is NOT detectable"
    assert not verify_lines(truncated, observed_heads=tuple(h.client.observed_heads)).ok, "heads seen by the peer expose the truncation"
    assert not verify_lines(truncated, expected_head=h.connector.audit.head).ok
    h.connector.audit.seal("2026-12-01T10:00:00Z")
    sealed = h.connector.audit.lines()
    assert verify_lines(sealed, require_seal=True).ok
    assert not verify_lines(sealed[:-1], require_seal=True).ok and not verify_lines(sealed[:-3], require_seal=True).ok
    forged = list(sealed)
    forged[-1] = forged[-1].replace('"count":' + str(len(sealed) - 1), '"count":1')
    assert not verify_lines(forged, require_seal=True).ok
    rewritten = chain_of(len(lines)).lines()  # a self-consistent rewrite of the whole history is only caught through the anchors
    assert verify_lines(rewritten).ok and not verify_lines(rewritten, observed_heads=tuple(h.client.observed_heads)).ok


@pytest.mark.parametrize("fields", [
    {"ts_utc": TS, "title": "Floor plan A"}, {"ts_utc": TS, "tool": {"nested": "x"}}, {"ts_utc": TS, "tool": ["a"]}, {"ts_utc": TS, "tool": "line\nbreak"},
    {"ts_utc": TS, "tool": "x" * 129}, {"ts_utc": TS, "tool": "caf\u00e9"}, {"ts_utc": TS, "duration_ms": -1}, {"ts_utc": TS, "duration_ms": 1.5},
    {"ts_utc": "yesterday"}, {"tool": "cad_list_documents"}, {"ts_utc": TS, "path": "D:/drawings/a.dwg"}, {"ts_utc": TS, "text": "attribute value"},
])  # fmt: skip
def test_audit_records_are_metadata_only(fields):
    """Requirement: AC-43, CTL-19, CTL-18. Threat: drawing content, paths or free text leaking into the audit trail."""
    chain = AuditChain()
    with pytest.raises(ValueError):
        chain.append(**fields)
    assert chain.records == [] and chain.head == GENESIS


def test_audit_sink_failure_refuses_and_does_not_extend_the_chain():
    """Requirement: AC-40, PT-31, E_AUDIT_UNAVAILABLE. Threat: operations continuing without an audit trail."""
    written = []
    state = {"fail": False}

    def sink(line: str) -> None:
        if state["fail"]:
            raise OSError("full")
        written.append(line)

    chain = AuditChain(sink)
    chain.append(**R1)
    state["fail"] = True
    with pytest.raises(ProtocolError) as err:
        chain.append(**R2)
    assert err.value.code == "E_AUDIT_UNAVAILABLE" and len(chain.records) == 1 and chain.head == chain.records[0]["hash"]
    state["fail"] = False
    chain.append(**R2)
    assert verify_lines(written).ok and len(written) == 2


def test_session_audit_covers_decisions_without_content():
    """Requirement: AC-17, AC-43, CTL-19. Threat: leakage of document identity or request content into the connector audit."""
    h = Harness()
    h.handshake()
    rid, frame = h.client.request("cad_list_documents", "READ", {"filter": "TOP-SECRET-LAYER"}, doc="secret-drawing-name")
    answer = h.send(frame) or h.session.pump()
    h.client.receive(answer)
    h.send(h.frame({"id": uuid(77), "seq": 2, "type": "request", "v": 3, "tool": "fake_commit_op", "class": "COMMIT", "args": {}, "deadline_ms": 1000}))
    text = "\n".join(h.connector.audit.lines())
    assert "TOP-SECRET-LAYER" not in text and "secret-drawing-name" not in text
    kinds = [(r["type"], r.get("result")) for r in h.connector.audit.records if r["type"] in ("begin", "end", "reject")]
    assert ("begin", None) in kinds and ("end", "ok") in kinds and ("reject", "E_CLASS_FORBIDDEN") in kinds
    assert verify_lines(h.connector.audit.lines(), observed_heads=tuple(h.client.observed_heads)).ok


# --------------------------------------------------------------------------- client-side verification (CTL-10/11, downgrade review)
def _tampered_ack(mutator, resign: bool = False):
    """Deliver a hello_ack modified in transit. ``resign=True`` models a connector that HOLDS the key and signs its modified parameters."""
    h = Harness()
    frame = h.client.start()
    hello = parse(frame)[0]
    ack = parse(h.send(frame))[0]
    mutator(ack)
    if resign:
        ack["proof_s"] = b64u_encode(proof_s(KEY, transcript_hash(hello, ack), CONNECTOR_PID, CLIENT_PID))
    return h, encode_frame(ack)


def test_client_rejects_a_forged_connector_proof():
    """Requirement: AC-23, CTL-11, E_AUTH. Threat: impersonation of the connector by a process that does not know the per-run key."""
    h, frame = _tampered_ack(lambda ack: ack.__setitem__("proof_s", b64u_encode(bytes(32))))
    with pytest.raises(ProtocolError) as err:
        h.client.receive(frame)
    assert err.value.code == "E_AUTH" and h.client.closed and h.client.state == "CLOSED"
    h2, frame2 = _tampered_ack(lambda ack: ack.__setitem__("nonce_s", b64u_encode(bytes(range(32)))))  # nonce substitution invalidates the proof
    with pytest.raises(ProtocolError):
        h2.client.receive(frame2)
    h3, frame3 = _tampered_ack(lambda ack: ack.__setitem__("pid", 31337))
    with pytest.raises(ProtocolError) as pid:
        h3.client.receive(frame3)
    assert pid.value.code == "E_CONNECTOR_UNAVAILABLE"


@pytest.mark.parametrize(("mutator", "code"), [
    (lambda ack: ack.__setitem__("max_class", "PROPOSE"), "E_CLASS_FORBIDDEN"),
    (lambda ack: ack.__setitem__("max_class", "COMMIT"), "E_CLASS_FORBIDDEN"),
    (lambda ack: ack.__setitem__("v", 1), "E_VERSION_UNSUPPORTED"),
    (lambda ack: ack.__setitem__("v", 2), "E_VERSION_UNSUPPORTED"),
    (lambda ack: ack.__setitem__("v", 4), "E_VERSION_UNSUPPORTED"),
    (lambda ack: ack.__setitem__("caps", ["cursor", "exec"]), "E_SCHEMA"),
    (lambda ack: ack["limits"].__setitem__("max_frame", 1 << 31), "E_SCHEMA"),
    (lambda ack: ack["limits"].__setitem__("max_frame", 10), "E_SCHEMA"),
    (lambda ack: ack["limits"].__setitem__("read_returned", 5001), "E_SCHEMA"),
    (lambda ack: ack["limits"].__setitem__("max_inflight", 8), "E_SCHEMA"),
    (lambda ack: ack.__setitem__("injected", "x"), "E_SCHEMA"),
    (lambda ack: ack.__setitem__("id", uuid(555)), "E_VERSION_UNSUPPORTED"),
])
def test_client_bounds_the_parameters_the_proof_does_not_authenticate(mutator, code):
    """Requirement: KG-1, C12, CTL-13, PROTOCOL 4. Threat: defence in depth - a connector that HOLDS the key (buggy or compromised) signs hostile parameters; the client's bounds are the second line."""
    h, frame = _tampered_ack(mutator, resign=True)
    with pytest.raises(ProtocolError) as err:
        h.client.receive(frame)
    assert err.value.code == code


def test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound():
    """Requirement: KG-1 (CLOSED by the amendment), NT-17, AM-1. Threat: message substitution - an in-path peer changing negotiated hello_ack parameters without the key."""
    for mutator in (lambda ack: ack["limits"].__setitem__("max_frame", 2048), lambda ack: ack.__setitem__("caps", []), lambda ack: ack.__setitem__("build", "evil-1.0"),
                    lambda ack: ack["caps"].reverse(), lambda ack: ack.__setitem__("max_class", "PROPOSE")):  # fmt: skip
        h, frame = _tampered_ack(mutator)
        with pytest.raises(ProtocolError) as err:
            h.client.receive(frame)
        assert err.value.code == "E_AUTH" and h.client.state == "CLOSED", "the PROOF now fails first (before any sanity bound)"


def test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses():
    """Requirement: PT-34, AC-32, E_SCHEMA. Threat: response injection / substitution (answer for another request, replayed answer, wrong seq echo)."""
    h = Harness()
    h.handshake()
    rid, frame = h.client.request("cad_list_documents", "READ", {})
    answer = h.send(frame) or h.session.pump()
    good = parse_tagged(answer)[0]
    for mutate in (lambda m: m.__setitem__("id", uuid(4040)), lambda m: m.__setitem__("seq", m["seq"] + 1), lambda m: m.__setitem__("ok", False)):
        fresh = Harness()
        fresh.handshake()
        fresh.client.request("cad_list_documents", "READ", {})
        forged = json.loads(json.dumps(good))
        mutate(forged)
        with pytest.raises(ProtocolError):  # correctly TAGGED by a peer that holds the session key, yet never trusted: the correlation checks are the second line
            fresh.client.receive(fresh.s2c_frame(forged))
    _, events = h.client.receive(answer)
    assert events and events[0][:3] == ("response", rid, True) and h.client.outcomes[rid] == "ANSWERED_OK"
    with pytest.raises(ProtocolError) as replay:
        h.client.receive(answer)  # the same answer a second time is a replay: the receive counter has moved on
    assert replay.value.code == "E_FRAME_AUTH"
    h2 = Harness()
    h2.handshake()
    h2.client.request("cad_list_documents", "READ", {})
    fake_error = {"audit_head": "0" * 64, "error": {"code": "E_INTERNAL", "message": "attacker text"}, "id": good["id"], "ok": False, "seq": good["seq"], "type": "response", "v": 3}
    with pytest.raises(ProtocolError):
        h2.client.receive(h2.s2c_frame(fake_error))


# --------------------------------------------------------------------------- sanitisers (CTL-15)
def test_sanitiser_strips_control_bidi_and_zero_width_and_truncates():
    """Requirement: AC-18, CTL-15. Threat: prompt-injection / spoofing through hidden or reordering characters in drawing text."""
    hostile = "Door\u202e\u200b\u2066\x00\x1b[31m\u200d\ufeffX"
    clean, changed = sanitize_text(hostile)
    assert clean == "Door[31mX" and changed
    assert sanitize_text("plain text") == ("plain text", False)
    clipped, was_cut = sanitize_text("a" * 5000)
    assert len(clipped) == 4096 and was_cut
    assert finite_or_none(1.5) == (1.5, False) and finite_or_none(float("nan")) == (None, True) and finite_or_none(1e300) == (None, True)
    assert finite_or_none(float("-inf")) == (None, True)


# --------------------------------------------------------------------------- seeded fuzz / property checks
def random_json_value(rng: random.Random, depth: int = 0):
    kind = rng.choice(["int", "str", "bool", "none", "list", "dict"] if depth < 4 else ["int", "str", "bool", "none"])
    if kind == "int":
        return rng.randint(-10**6, 10**6)
    if kind == "str":
        return "".join(rng.choice("abc xyz\u00e9\u4e2d0-_") for _ in range(rng.randint(0, 12)))
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "none":
        return None
    if kind == "list":
        return [random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {"".join(rng.choice("abcdefgh_01") for _ in range(rng.randint(1, 8))): random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def test_fuzz_canonical_roundtrip_and_key_order_independence():
    """Requirement: L-09, L-10, PROTOCOL 5 (canonical form), TV-02. Threat: parser/encoder ambiguity (two encodings of one meaning, lossy roundtrip)."""
    rng = random.Random(20261201)
    for _ in range(400):
        value = {"k": random_json_value(rng)}
        encoded = canonical_bytes(value)
        assert decode_message(encoded) == value
        shuffled = {"z": 1, "k": value["k"]}
        assert canonical_bytes({"k": value["k"], "z": 1}) == canonical_bytes(shuffled)
        assert canonical_bytes(decode_message(encoded)) == encoded


def test_fuzz_decoder_never_raises_never_over_buffers_and_is_chunking_invariant():
    """Requirement: AC-25, L-02, PROTOCOL 2. Threat: crashes or unbounded memory on arbitrary bytes; results depending on how TCP-like chunks are cut."""
    rng = random.Random(7)
    messages = [ping(i) for i in range(1, 15)]
    plain = b"".join(encode_frame(m) for m in messages)  # handshake-mode framing
    tagged = b"".join(seal_payload(canonical_bytes(m), KEY, counter) for counter, m in enumerate(messages))  # established-mode framing
    for stream, mode in ((plain, None), (tagged, KEY)):
        for _ in range(60):
            cuts = sorted(rng.sample(range(1, len(stream)), rng.randint(1, 12)))
            parts = [stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)])]
            decoder = FrameDecoder(lambda: 0.0)
            if mode:
                decoder.activate(mode)
            got = [f.message for part in parts for f in decoder.feed(part)]
            assert got == messages and decoder.buffered == 0
    for _ in range(300):
        decoder = FrameDecoder(lambda: 0.0, max_payload=2048)
        if rng.random() < 0.5:
            decoder.activate(KEY)
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300)))
        if rng.random() < 0.5:
            blob = MAGIC + rng.randint(0, 3000).to_bytes(4, "big") + blob
        frames = decoder.feed(blob)
        assert all((f.message is None) != (f.error is None) for f in frames)
        assert decoder.buffered <= 8 + 2048 + 32
        if decoder.tagged:
            assert decoder.parse_calls == 0, "no byte of an unauthenticated tagged frame ever reaches the JSON parser"


def test_fuzz_mutated_authenticated_requests_never_execute_without_passing_the_schema():
    """Requirement: AC-25, AC-11, PT-10. Threat: any byte-level corruption of a request reaching a handler or crashing the session."""
    rng = random.Random(99)
    executed = 0
    for i in range(400):
        payload = bytearray(canonical_bytes(request(1, n=1)))
        for _ in range(rng.randint(1, 3)):
            op, pos = rng.choice("fid"), rng.randrange(len(payload))
            if op == "f":
                payload[pos] ^= 1 << rng.randrange(8)
            elif op == "i":
                payload.insert(pos, rng.randrange(256))
            elif len(payload) > 4:
                del payload[pos]
        h = Harness()
        raw_handshake(h)
        h.send(h.payload_frame(bytes(payload)))  # authenticated but mutated payload: must not raise
        if h.session.handled_requests:
            executed += 1
            decoded = decode_message(bytes(payload))
            assert validate(decoded, "to_connector") == "request" and decoded["tool"] == "cad_list_documents" and decoded["class"] == "READ"
    assert h_valid_executes()
    assert executed < 400


def h_valid_executes() -> bool:
    h = Harness()
    raw_handshake(h)
    h.send(h.frame(request(1, n=1)))
    return h.session.handled_requests == 1


def test_fuzz_message_sequences_keep_the_session_invariants():
    """Requirement: AC-28, AC-29, PT-14, PT-16, PT-17, PT-23. Threat: state-machine confusion by hostile message orderings."""
    rng = random.Random(4242)
    pool = [
        lambda s, n: ping(s, n), lambda s, n: request(s, "cad_list_documents", n=n), lambda s, n: request(s, "cad_slow_read", n=n, args={"steps": 3}),
        lambda s, n: request(s, "fake_commit_op", "COMMIT", n=n), lambda s, n: request(s, "nope", n=n),
        lambda s, n: {"id": uuid(7000 + n), "seq": s, "target": uuid(2000 + n), "type": "cancel", "v": 3},
        lambda s, n: {"id": uuid(8000 + n), "seq": s, "type": rng.choice(["propose", "commit", "hello", "auth", "response", "shutdown", "x"]), "v": 3},
        lambda s, n: hello_message(bytes([n % 250]) * 32),
    ]  # fmt: skip
    for round_no in range(60):
        h = Harness(seed=bytes([round_no]))
        if rng.random() < 0.8:
            raw_handshake(h)
        seq, ever_ready = 0, h.session.state == "READY"
        for _step in range(rng.randint(1, 25)):
            seq += rng.choice([1, 1, 1, 1, 0, 2])
            message = rng.choice(pool)(seq, rng.randint(0, 6))
            h.send(h.frame(message))  # tagged once a session key exists, otherwise a plain handshake frame (hostile ordering before the handshake)
            h.session.pump()
            if rng.random() < 0.2:
                h.clock.advance(rng.choice([0.1, 3, 20]))
                h.session.tick()
            ever_ready = ever_ready or h.session.state == "READY"
            # invariants: handlers start only for accepted READ requests of an authenticated session; never a PROPOSE/COMMIT entry
            assert h.session.handled_requests == len(h.spies.started) and h.spies.forbidden_started == 0
            assert h.session.handled_requests == 0 or ever_ready
            assert all(name in ("cad_list_documents", "cad_slow_read") for name in h.spies.started)
        assert h.session.state in ("AWAIT_HELLO", "AWAIT_AUTH", "READY", "CLOSED")


def test_fuzz_unauthenticated_sessions_never_start_a_handler():
    """Requirement: AC-23, PT-14, CTL-11. Threat: any pre-authentication byte sequence reaching the request path."""
    rng = random.Random(5)
    for _ in range(200):
        h = Harness(seed=bytes([rng.randrange(256)]))
        messages = [request(1), ping(1), hello_message(bytes(32)), {"id": uuid(3), "proof_c": b64u_encode(bytes(32)), "session_id": b64u_encode(bytes(16)), "type": "auth"}, request(2)]
        rng.shuffle(messages)
        for m in messages[: rng.randint(1, 5)]:
            h.send(encode_frame(m))
        assert h.session.handled_requests == 0 and h.spies.started == [] and h.session.state != "READY"


def test_fuzz_audit_single_mutation_is_always_detected():
    """Requirement: AC-41, CTL-19. Threat: any single-character change of any audit line going unnoticed."""
    rng = random.Random(11)
    base = chain_of(8).lines()
    for _ in range(300):
        lines = list(base)
        i = rng.randrange(len(lines))
        pos = rng.randrange(len(lines[i]))
        replacement = rng.choice("0123456789abcdefXYZ\" ")
        if lines[i][pos] == replacement:
            continue
        lines[i] = lines[i][:pos] + replacement + lines[i][pos + 1 :]
        assert not verify_lines(lines).ok


def test_fuzz_validator_only_ever_raises_protocol_errors():
    """Requirement: AC-25, PT-10. Threat: unexpected exception types (crash/DoS) from hostile JSON shapes reaching the schema layer."""
    rng = random.Random(3)
    for _ in range(600):
        message = {"type": rng.choice(["request", "ping", "cancel", "hello", "auth", "response", "propose", None, 1, ["x"], {"a": 1}]),
                   "seq": random_json_value(rng), "id": random_json_value(rng), "v": random_json_value(rng), "tool": random_json_value(rng)}  # fmt: skip
        for direction in ("to_connector", "to_client"):
            try:
                validate(message, direction)
            except ProtocolError as err:
                assert err.code in MESSAGES
