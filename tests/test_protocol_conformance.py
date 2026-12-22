"""G1A protocol conformance tests (PT-01 ... PT-35 of docs/AUTOCAD_CONNECTOR_PROTOCOL.md) against an in-memory FAKE PEER.

No transport, no pipe, no AutoCAD, no drawing. Every test names the requirement it covers and the threat its negative cases address
("Requirement:" / "Threat:" lines are parsed by tests/test_protocol_traceability.py). Time is virtual and randomness deterministic.

G1A.2 (CCB-IPC/3): after the handshake every frame is tagged, a fatal error sends NOTHING, and `shutdown` is a two-way half-close. The
per-message-authentication matrix itself (FM / CT / ST / SD / IO / KY / MT) is in tests/test_protocol_v3.py.
"""
from __future__ import annotations

import hashlib
import json
import time
import tracemalloc

import pytest
from protocol_support import (CANARY, CLIENT_PID, CONNECTOR_PID, KEY, PEER, DetRng, FakeClock, Harness, QueueRng, Spies, auth_message, hello_message, make_connector,
                              parse, parse_tagged, ping, proofs_for, raw_frame, raw_handshake, request, uuid, vector_session, wire_bytes)  # fmt: skip

from claude_cad_bridge.ipc_protocol.canonical import b64u_decode, b64u_encode, canonical_bytes, decode_message
from claude_cad_bridge.ipc_protocol.errors import MESSAGES, ProtocolError
from claude_cad_bridge.ipc_protocol.framing import HARD_MAX_PAYLOAD, HS_MAX_PAYLOAD, MAGIC, FrameDecoder, encode_frame, encode_tagged_frame, frame_tag, seal_payload
from claude_cad_bridge.ipc_protocol.handshake import backoff_delay, check_connection_info
from claude_cad_bridge.ipc_protocol.results import make_cursor, page_items, read_cursor, sanitize_text
from claude_cad_bridge.ipc_protocol.session import PeerInfo


def code_of(out: bytes) -> str:
    messages = parse_tagged(out)
    assert len(messages) == 1 and messages[0].get("ok") is False, messages
    return messages[0]["error"]["code"]


def ready() -> Harness:
    h = Harness()
    raw_handshake(h)
    return h


def fatal(h: Harness, out: bytes, code: str) -> None:
    """After a fatal error the session is FAILED with that code and NOTHING was sent (no error frame, no shutdown)."""
    assert out == b"" and h.session.closed and h.session.close_code == code and h.session.end_result == "failed", (out, h.session.close_code)


# --------------------------------------------------------------------------- framing (PT-01 .. PT-10, L-01 .. L-11)
def test_pt01_tv01_ping_frame_and_pong_echo():
    """Requirement: PT-01, PT-34, TV-01, L-01. Threat: frame-format ambiguity; correlation confusion."""
    v = vector_session()
    frame = encode_tagged_frame({"id": uuid(1), "seq": 1, "type": "ping", "v": 3}, v["k_c2s"], 0)
    assert frame.hex() == (
        "43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a337d"
        "70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182")
    assert len(frame) == 40 + 73, "a tagged frame is exactly 40 + N bytes"
    h = ready()
    reply = parse_tagged(h.send(h.frame({"id": uuid(1), "seq": 1, "type": "ping", "v": 3})))
    assert reply == [{"id": uuid(1), "seq": 1, "type": "pong", "v": 3}]


@pytest.mark.parametrize("magic", [b"CCB1", b"CCB2", b"XCB3", b"CCB4", b"ccb3", b"\x00\x00\x00\x00"])
@pytest.mark.parametrize("authenticated", [False, True])
def test_pt02_bad_magic_closes_connection(authenticated, magic):
    """Requirement: PT-02, L-01, FM-01, E_BAD_FRAME. Threat: protocol confusion / desynchronisation, injection of foreign protocols, downgrade to a withdrawn version."""
    h = ready() if authenticated else Harness()
    out = h.send(magic + b"\x00\x00\x00\x02{}")  # the withdrawn magics CCB1 / CCB2 are simply wrong magics (NT-16, T-4)
    fatal(h, out, "E_BAD_FRAME")  # nothing is sent, before or after authentication (no oracle)
    assert h.send(b"anything") == b""


def test_pt02_magic_is_checked_as_soon_as_a_differing_byte_arrives():
    """Requirement: PT-02, L-01, F-1, FM-02. Threat: waiting for a full header while a hostile peer trickles garbage."""
    decoder = FrameDecoder(lambda: 0.0)
    frames = decoder.feed(b"XXXX")
    assert frames[0].error is not None and frames[0].error.code == "E_BAD_FRAME" and decoder.dead
    for prefix in (b"X", b"CX", b"CCX", b"CCBX"):  # the first byte that differs ends it: incremental, not at four bytes
        d = FrameDecoder(lambda: 0.0)
        assert d.feed(prefix)[0].error.code == "E_BAD_FRAME", prefix
    for prefix in (b"C", b"CC", b"CCB", b"CCB3"):  # a correct prefix is merely incomplete
        d = FrameDecoder(lambda: 0.0)
        assert d.feed(prefix) == [] and not d.dead, prefix


def test_pt03_oversize_header_is_refused_before_any_body_is_buffered():
    """Requirement: PT-03, L-02, L-03, F-3, FM-07, IO-06, E_FRAME_TOO_LARGE. Threat: memory exhaustion via a hostile length prefix (4 GiB claim)."""
    decoder = FrameDecoder(lambda: 0.0)
    decoder.activate(bytes(range(32)))
    junk = b"A" * 65_536  # one transport read; built before measuring: only the decoder's own allocations count
    tracemalloc.start()
    frames = decoder.feed(MAGIC + b"\xff\xff\xff\xff")
    for _ in range(128):  # 8 MiB of junk keeps arriving after the refusal
        decoder.feed(junk)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert frames[0].error.code == "E_FRAME_TOO_LARGE" and decoder.dead
    assert decoder.buffered == 0 and peak < 256 * 1024, (decoder.buffered, peak)
    for length, configured in ((1_048_577, 1_048_576), (HARD_MAX_PAYLOAD + 1, 10**9)):  # a configured value above the hard ceiling is clamped
        d = FrameDecoder(lambda: 0.0, max_payload=configured)
        d.activate(KEY)
        assert d.feed(MAGIC + length.to_bytes(4, "big"))[0].error.code == "E_FRAME_TOO_LARGE"
    d = FrameDecoder(lambda: 0.0, max_payload=10**9)
    d.activate(KEY)
    assert d.feed(MAGIC + (1_048_577).to_bytes(4, "big")) == [], "below the hard ceiling and not refused"


def test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not():
    """Requirement: PT-03, L-02, F-3, FM-06, FM-12, E_FRAME_TOO_LARGE. Threat: off-by-one in the size limit."""
    def payload(size: int) -> bytes:
        base = len(canonical_bytes({"pad": ""}))
        return canonical_bytes({"pad": "x" * (size - base)})

    exact, over = payload(1024), payload(1025)
    assert len(exact) == 1024
    d = FrameDecoder(lambda: 0.0, 1024)
    d.activate(KEY)
    assert d.feed(seal_payload(exact, KEY, 0))[0].message == {"pad": "x" * (1024 - len(canonical_bytes({"pad": ""})))}
    d = FrameDecoder(lambda: 0.0, 1024)
    d.activate(KEY)
    assert d.feed(seal_payload(over, KEY, 0))[0].error.code == "E_FRAME_TOO_LARGE"
    with pytest.raises(ProtocolError):
        encode_tagged_frame({"pad": "x" * 2000}, KEY, 0, 1024)  # the sender refuses to build an oversize frame as well
    assert HS_MAX_PAYLOAD == 4096  # handshake frames: 4096 accepted, 4097 refused from the header
    assert FrameDecoder(lambda: 0.0).feed(raw_frame(payload(4096)))[0].message is not None
    assert FrameDecoder(lambda: 0.0).feed(raw_frame(payload(4097)))[0].error.code == "E_FRAME_TOO_LARGE"
    with pytest.raises(ProtocolError):
        encode_frame({"pad": "x" * 4097})


def test_pt04_stalled_body_times_out_on_the_virtual_clock():
    """Requirement: PT-04, L-04, F-6, IO-07, E_BAD_FRAME. Threat: slow-loris holding the single connection slot."""
    h = ready()
    h.send(MAGIC + (100).to_bytes(4, "big") + b'{"a"')
    h.clock.advance(4.9)
    assert h.session.tick() == b"" and not h.session.closed
    h.clock.advance(0.2)
    fatal(h, h.session.tick(), "E_BAD_FRAME")
    fresh = Harness()  # before authentication: silent close as well
    fresh.send(MAGIC + (100).to_bytes(4, "big") + b'{"a"')
    fresh.clock.advance(6)
    assert fresh.session.tick() == b"" and fresh.session.closed and fresh.session.close_code == "E_BAD_FRAME"
    assert fresh.connector.active.closed


def test_pt05_header_trickle_is_closed_within_five_seconds():
    """Requirement: PT-05, L-04. Threat: slow-loris on the 8-byte header (one byte per second)."""
    h = Harness()
    closed_at = None
    for second, byte in enumerate(MAGIC + (50).to_bytes(4, "big")):
        h.send(bytes([byte]))
        h.clock.advance(1)
        h.session.tick()
        if h.session.closed:
            closed_at = second + 1
            break
    assert closed_at is not None and closed_at <= 5, closed_at


@pytest.mark.parametrize("payload", [b"\xff\xfe{}", b"\xef\xbb\xbf{}", b'{"a":"\\ud800"}', b'{"a":"\xc0\xaf"}', b"\x80"])
def test_pt06_invalid_utf8_bom_and_lone_surrogates(payload):
    """Requirement: PT-06, L-11, FM-10, E_BAD_JSON. Threat: parser differentials through invalid encodings (authenticated payload, so only the JSON can be wrong)."""
    h = ready()
    fatal(h, h.send(h.payload_frame(payload)), "E_BAD_JSON")


@pytest.mark.parametrize("payload", [b'{"a":1,"a":2}', b'{"A":1}', b'{"' + b"a" * 33 + b'":1}', '{"\u00e9":1}'.encode(), b'{"a b":1}', b'{"":1}'])
def test_pt07_duplicate_and_illegal_keys(payload):
    """Requirement: PT-07, L-09, FM-10, E_BAD_JSON. Threat: duplicate-key ambiguity (first-wins vs last-wins), key smuggling."""
    h = ready()
    fatal(h, h.send(h.payload_frame(payload)), "E_BAD_JSON")


@pytest.mark.parametrize("payload", [b'{"v":NaN}', b'{"v":Infinity}', b'{"v":-Infinity}', b'{"v":0x10}', b'{"v":1e999}', b'{"v":1} {}', b'{"v":01}',
                                     b'{"v":123456789012345678901}', b'{"v":+1}', b'{"v":1,}', b"{", b"{'a':1}"])  # fmt: skip
def test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers(payload):
    """Requirement: PT-08, L-10, FM-10, E_BAD_JSON. Threat: non-finite numbers poisoning arithmetic; trailing-data and syntax-extension ambiguity."""
    h = ready()
    fatal(h, h.send(h.payload_frame(payload)), "E_BAD_JSON")


@pytest.mark.parametrize("payload", [b'{"v":1.5}', b'{"v":3.0}', b'{"v":-0.0}', b'{"v":1e3}', b'{"v":1E-2}', b'{"v":[0.5]}', b'{"a":{"b":2.0}}'])
def test_pt08_floats_are_refused_everywhere_in_the_protocol(payload):
    """Requirement: PT-08, L-10, N-1, N-7, decision 4, E_BAD_JSON. Threat: cross-language number ambiguity (1e3 versus 1000.0, 3.0 as an integer)."""
    h = ready()
    fatal(h, h.send(h.payload_frame(payload)), "E_BAD_JSON")
    with pytest.raises(ProtocolError) as err:
        decode_message(payload)
    assert err.value.code == "E_BAD_JSON"
    with pytest.raises(ProtocolError) as enc:
        canonical_bytes(json.loads(payload))  # the encoder refuses to produce one as well
    assert enc.value.code == "E_BAD_JSON"


@pytest.mark.parametrize("payload", [b"[]", b'"x"', b"1", b"null", b"true"])
def test_pt08_top_level_must_be_an_object(payload):
    """Requirement: PT-08, L-08, N-7, decision 6, E_BAD_JSON. Threat: structural confusion (an authenticated peer sending a bare array, string, number, null or boolean)."""
    h = ready()
    fatal(h, h.send(h.payload_frame(payload)), "E_BAD_JSON")  # only an authenticated peer can get here, so ending its own session is no denial of service by a third party


def _nested(depth: int) -> bytes:
    return b'{"a":' * (depth - 1) + b"{}" + b"}" * (depth - 1)


def test_pt09_depth_string_and_array_limits_are_exact():
    """Requirement: PT-09, L-06, L-07, L-08, E_SCHEMA. Threat: parser resource exhaustion by nesting, long strings, huge arrays."""
    assert decode_message(_nested(16)) is not None
    for bad in (_nested(17), b'{"s":"' + b"x" * 65_537 + b'"}', b'{"a":[' + b",".join([b"0"] * 10_001) + b"]}"):
        with pytest.raises(ProtocolError) as err:
            decode_message(bad)
        assert err.value.code == "E_SCHEMA"
    assert decode_message(b'{"s":"' + b"x" * 65_536 + b'"}')
    assert decode_message(b'{"a":[' + b",".join([b"0"] * 10_000) + b"]}")
    started = time.monotonic()
    with pytest.raises(ProtocolError) as bomb:  # a nesting bomb must be refused without recursion errors or long scans
        decode_message(b"[" * 500_000)
    assert bomb.value.code == "E_SCHEMA" and time.monotonic() - started < 5
    h = ready()
    assert code_of(h.send(h.payload_frame(_nested(17)))) == "E_SCHEMA" and not h.session.closed


def test_pt10_schema_violations_are_rejected_and_never_executed():
    """Requirement: PT-10, PT-34, PT-19, E_SCHEMA. Threat: parameter smuggling (approved/confirmed/force), type confusion, look-alike ids."""
    h = ready()
    bad = [
        request(1, approved=True), request(2, confirmed="yes"), {k: v for k, v in request(3).items() if k != "tool"},
        request(4, deadline_ms="1000"), request(5, deadline_ms=True), request(6, deadline_ms=99),
        request(7, id="not-a-uuid"), request(8, id="0000000A-0000-4000-8000-00000000000A"), request(9, v=1), request(10, v=2), request(11, **{"class": "read"}),
        request(12, args=[]), request(13, tool="CAD_LIST_DOCUMENTS"), request(14, doc="bad doc!"), request(15, type="Request"), request(16, type=["request"]),
        request(17, type={"a": 1}), request(18, id=None), request(19, id=1234), request(20, id="00000000-0000-4000-c000-000000000020"),
        request(21, id="{00000000-0000-4000-8000-000000000021}"), request(22, id="urn:uuid:00000000-0000-4000-8000-000000000022"),
        request(23, id="00000000000040008000000000000023"),
    ]  # fmt: skip
    invalid_id = {7, 8, 18, 19, 20, 21, 22, 23}  # decision 2: only the lower-case hyphenated v4 spelling is an id
    for seq, message in enumerate(bad, start=1):
        message["seq"] = seq
        reply = parse_tagged(h.send(h.frame(message)))
        assert reply[0]["error"]["code"] == "E_SCHEMA", (seq, reply)
        assert reply[0]["id"] == (None if seq in invalid_id else message["id"]), (seq, reply)
        assert reply[0]["seq"] == seq
        assert reply[0]["error"]["message"] == MESSAGES["E_SCHEMA"]
    assert h.session.handled_requests == 0 and h.spies.started == [] and not h.session.closed


def test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number():
    """Requirement: PT-10, PT-17, decision 5, E_SCHEMA. Threat: sequence confusion through bool/zero/negative/string/oversized seq values."""
    h = ready()
    for seq in ("1", True, 0, -1, None, 2**31, 2**40):
        message = request(1)
        message["seq"] = seq
        reply = parse_tagged(h.send(h.frame(message)))
        assert reply[0]["error"]["code"] == "E_SCHEMA" and reply[0]["seq"] is None
    assert parse_tagged(h.send(h.frame(ping(1))))[0]["type"] == "pong"  # seq 1 was never consumed


# --------------------------------------------------------------------------- handshake (PT-11 .. PT-15)
def test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common():
    """Requirement: PT-11, NT-16, AM-3, ST-06, T-4, PROTOCOL 4, E_VERSION_UNSUPPORTED. Threat: protocol downgrade to the withdrawn versions 1 and 2 / version confusion."""
    for versions, expected in (((1,), "E_VERSION_UNSUPPORTED"), ((2,), "E_VERSION_UNSUPPORTED"), ((1, 2), "E_VERSION_UNSUPPORTED"), ((0,), "E_VERSION_UNSUPPORTED"),
                               ((), "E_SCHEMA"), ((4, 5), "E_VERSION_UNSUPPORTED"), ((99, 100, 65_535), "E_VERSION_UNSUPPORTED")):  # fmt: skip
        h = Harness()
        assert h.send(encode_frame(hello_message(bytes(32), versions=versions))) == b"" and h.session.close_code == expected
        assert any(r.get("result") == expected for r in h.connector.audit.records), "the refusal is audited"
    for versions in ((3,), (2, 3), (1, 2, 3), (3, 4)):
        h = Harness()
        ack = parse(h.send(encode_frame(hello_message(bytes(range(32)), versions=versions))))[0]
        assert ack["v"] == 3 and ack["max_class"] == "READ", "the highest COMMON version is selected; versions 1 and 2 can never be selected"


def test_pt12_wrong_proofs_throttle_and_lock_authentication():
    """Requirement: PT-12, AC-33, E_AUTH, E_AUTH_THROTTLED. Threat: online guessing of the handshake proof."""
    clock, spies = FakeClock(), Spies()
    connector = make_connector(clock, DetRng(b"c"), spies)

    def attempt(n: int, good: bool):
        session = connector.accept(PEER)
        hello = hello_message(bytes([n]) * 32)
        ack = parse(session.receive(encode_frame(hello)))[0]
        mac = proofs_for(hello, ack)[2] if good else bytes(32)
        out = session.receive(encode_frame(auth_message(ack, mac)))
        return session, out

    for n in (1, 2, 3):
        session, out = attempt(n, good=False)
        assert out == b"" and session.closed and session.close_code == "E_AUTH"
    with pytest.raises(ProtocolError) as locked:
        connector.accept(PEER)
    assert locked.value.code == "E_AUTH_THROTTLED"
    clock.advance(59)
    with pytest.raises(ProtocolError):
        connector.accept(PEER)
    clock.advance(2)
    session, out = attempt(9, good=True)
    assert parse(out)[0]["type"] == "auth_ok" and session.state == "READY"
    session.disconnect()
    for n in (20, 21, 22, 23):  # failures spread over more than 60 s never lock
        attempt(n, good=False)
        clock.advance(61)
    good_session, _ = attempt(30, good=True)
    assert good_session.state == "READY"


def test_pt12_right_proof_with_foreign_session_id_is_refused():
    """Requirement: PT-12, NT-23, E_AUTH. Threat: session splicing (proof of one session presented for another)."""
    h = Harness()
    hello = hello_message(bytes([5]) * 32)
    ack = parse(h.send(encode_frame(hello)))[0]
    pc = proofs_for(hello, ack)[2]
    out = h.send(encode_frame({"id": uuid(2), "proof_c": b64u_encode(pc), "session_id": b64u_encode(bytes(16)), "type": "auth"}))
    assert out == b"" and h.session.close_code == "E_AUTH"


def test_pt13_reflected_connector_proof_is_not_accepted():
    """Requirement: PT-13, NT-13, TV-03, E_AUTH. Threat: reflection / role confusion (the connector's own proof returned as the client's)."""
    h = Harness()
    hello = hello_message(bytes([7]) * 32)
    ack = parse(h.send(encode_frame(hello)))[0]
    _, ps, pc, _ = proofs_for(hello, ack)
    assert ps != pc
    out = h.send(encode_frame(auth_message(ack, ps)))
    assert out == b"" and h.session.close_code == "E_AUTH"


@pytest.mark.parametrize("first", ["request", "ping", "auth"])
def test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication(first):
    """Requirement: PT-14, E_AUTH. Threat: unauthenticated use of the request path; skipping the handshake."""
    h = Harness()
    message = {"request": request(1), "ping": ping(1), "auth": {"id": uuid(2), "proof_c": b64u_encode(bytes(32)), "session_id": b64u_encode(bytes(16)), "type": "auth"}}[first]
    assert h.send(encode_frame(message)) == b"" and h.session.close_code == "E_AUTH" and h.session.handled_requests == 0
    h2 = Harness()  # after hello but before auth
    parse(h2.send(encode_frame(hello_message(bytes([9]) * 32))))
    assert h2.send(encode_frame(request(1))) == b"" and h2.session.closed and h2.session.handled_requests == 0 and h2.spies.started == []


def test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end():
    """Requirement: PT-15, TV-03, TV-06, AM-1, AM-2, AM-5, ST-01. Threat: proof construction drift (labels, transcript members, pid order, key confirmation, key schedule)."""
    sid, nonce_c, nonce_s = bytes(range(0x10, 0x20)), bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80))
    clock, spies = FakeClock(), Spies()
    connector = make_connector(clock, QueueRng(sid, nonce_s), spies, build="0.0.0-g1a+fake")
    session = connector.accept(PeerInfo(CLIENT_PID, PEER.image, PEER.cmdline))
    hello = hello_message(nonce_c)
    ack = parse(session.receive(encode_frame(hello)))[0]
    transcript, ps, pc, _ = proofs_for(hello, ack)
    ack_without_proof = {k: v for k, v in ack.items() if k != "proof_s"}
    assert len(canonical_bytes(hello)) == 218 and len(canonical_bytes(ack_without_proof)) == 351
    assert transcript.hex() == "897f3d15113d202e022997eb2355f844c1b3f76a18e33ec10c250eb8691530db"
    assert ack["session_id"] == "EBESExQVFhcYGRobHB0eHw" and ack["nonce_s"] == "YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8"
    assert ack["proof_s"] == "LzGt7mcOFdiOxGBbXSHvUgfFp6tM0DgMvyBFnJCY1kk" and b64u_encode(ps) == ack["proof_s"]
    assert b64u_encode(pc) == "zTDnX-JzS_0yLh1f30hblspe-TjQOaFor2oSbh36kGM" and ps != pc
    out = parse(session.receive(encode_frame(auth_message(ack, pc))))[0]
    assert out["type"] == "auth_ok" and out["ok_proof"] == "IPamrEDGhnjFl9wFEyVZ0V-1GmDalWmFb4IY9xB_ZO4"
    assert b64u_encode(nonce_c) == "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8"
    v = vector_session()
    assert v["secret"].hex() == "821a9fff4c9e11667cd76f72f139182ded129129a0ea6439ab9bcfd6f5c1fc56"
    assert v["k_c2s"].hex() == "2d52cedd14a9d9230e7ba0811b25690bb0df186b5c9493e2909d5d3da14524ba"
    assert v["k_s2c"].hex() == "b4f2f480f3eb1124bd4bc0d673be0572113887be24a639cf137b740cba6a1fa4"
    assert session.state == "READY" and session.tx_counter == 0 and session.rx_counter == 0
    for withdrawn in ("O3ZSwOQ2JXESBGdUHfS7auPLFW4HjeVAwRkTGVX1fbY", "BJJkynDpUyLRtGWCCT3cbSnTMHFiJnN5tShW5cPVm7Q"):  # the version-1 and version-2 values
        assert ack["proof_s"] != withdrawn, "a withdrawn version's value must not appear"


# --------------------------------------------------------------------------- replay and ordering (PT-16 .. PT-18)
def test_pt16_duplicate_request_id_is_not_executed_twice():
    """Requirement: PT-16, AC-28, E_REPLAY. Threat: replay of an authenticated request within a session."""
    h = ready()
    assert h.send(h.frame(request(1, n=1))) == b""
    answer = parse_tagged(h.session.pump())[0]
    assert answer["ok"] is True
    assert code_of(h.send(h.frame(request(2, n=1)))) == "E_REPLAY"
    assert h.spies.started == ["cad_list_documents"] and h.session.handled_requests == 1
    assert code_of(h.send(h.frame({"id": uuid(2001), "seq": 3, "type": "ping", "v": 3}))) == "E_REPLAY", "ids are shared by all message kinds"


def test_pt17_sequence_gaps_and_regressions_are_fatal():
    """Requirement: PT-17, E_SEQ. Threat: message reordering, dropping and re-injection."""
    for first, second in ((2, None), (1, 1), (1, 3), (1, 0)):
        h = ready()
        out = h.send(h.frame(ping(first, n=50)))
        if second is None:
            fatal(h, out, "E_SEQ")
            continue
        assert parse_tagged(out)[0]["type"] == "pong"
        out2 = h.send(h.frame({"id": uuid(77), "seq": second, "type": "ping", "v": 3})) if second >= 1 else h.send(h.frame({"id": uuid(77), "seq": 5, "type": "ping", "v": 3}))
        fatal(h, out2, "E_SEQ")


def test_pt18_replaying_a_recorded_session_is_useless():
    """Requirement: PT-18, AC-28, CT-08, E_AUTH, E_FRAME_AUTH. Threat: replay of captured frames (hello/auth/requests) into a new connection."""
    h1 = Harness()
    h1.handshake()
    h1.call("cad_list_documents")
    recorded = list(h1.recorded)
    hello_bytes, auth_bytes = recorded[0], recorded[1]
    # (a) same connector: the client nonce was already used
    h1.session.disconnect()
    session = h1.connector.accept(PEER)
    assert session.receive(hello_bytes) == b"" and session.close_code == "E_AUTH"
    # (b) restarted connector (fresh randomness): hello is accepted again, but the recorded auth proof no longer fits the new nonce_s
    h2 = Harness(seed=b"restarted")
    ack = parse(h2.send(hello_bytes))[0]
    assert ack["nonce_s"] != "" and h2.session.state == "AWAIT_AUTH"
    assert h2.send(auth_bytes) == b"" and h2.session.close_code == "E_AUTH" and h2.session.handled_requests == 0
    # (c) a recorded request as the very first frame
    h3 = Harness(seed=b"third")
    assert h3.send(recorded[2]) == b"" and h3.session.close_code == "E_AUTH" and h3.spies.started == []
    # (d) a recorded TAGGED frame replayed into another established session (same K, fresh nonces => other keys): the tag fails
    h4 = Harness(seed=b"fourth")
    raw_handshake(h4, nonce_c=bytes([0x77]) * 32)
    assert h4.send(recorded[2]) == b"" and h4.session.close_code == "E_FRAME_AUTH" and h4.session.handled_requests == 0 and h4.spies.started == []


# --------------------------------------------------------------------------- class ceiling and tool table (PT-19 .. PT-21)
def test_pt19_class_ceiling_and_reserved_message_types():
    """Requirement: PT-19, AC-11, CTL-01, E_CLASS_FORBIDDEN. Threat: class escalation; PROPOSE/COMMIT and approval messages must not exist in v1."""
    h = ready()
    assert code_of(h.send(h.frame(request(1, "fake_propose_op", "PROPOSE")))) == "E_CLASS_FORBIDDEN"
    assert code_of(h.send(h.frame(request(2, "fake_commit_op", "COMMIT")))) == "E_CLASS_FORBIDDEN"
    for seq, kind in enumerate(("propose", "challenge", "commit", "decision"), start=3):
        message = {"id": uuid(500 + seq), "seq": seq, "type": kind, "v": 3, "args": {"approved": True}}
        assert code_of(h.send(h.frame(message))) == "E_CLASS_FORBIDDEN"
    assert h.spies.forbidden_started == 0 and h.session.handled_requests == 0 and not h.session.closed
    assert sum(1 for r in h.connector.audit.records if r.get("result") == "E_CLASS_FORBIDDEN") == 6, "every refusal is audited"
    pre = Harness()  # before authentication a reserved message is simply not a hello
    assert pre.send(encode_frame({"id": uuid(1), "seq": 1, "type": "commit", "v": 3})) == b"" and pre.session.close_code == "E_AUTH"
    greedy = Harness()
    ack = parse(greedy.send(encode_frame(hello_message(bytes([3]) * 32, want="COMMIT"))))[0]
    assert ack["max_class"] == "READ", "the client cannot raise the ceiling"


def test_pt20_declared_class_must_match_the_connector_table():
    """Requirement: PT-20, AC-11, E_CLASS_MISMATCH. Threat: a client lying about the class of a tool."""
    h = ready()
    assert code_of(h.send(h.frame(request(1, "cad_list_documents", "PROPOSE")))) == "E_CLASS_MISMATCH"
    assert code_of(h.send(h.frame(request(2, "fake_commit_op", "READ")))) == "E_CLASS_MISMATCH"
    assert code_of(h.send(h.frame(request(3, "cad_list_documents", "COMMIT")))) == "E_CLASS_MISMATCH"
    assert h.spies.started == [] and h.spies.forbidden_started == 0


def test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler():
    """Requirement: PT-21, E_UNKNOWN_TOOL, E_SCHEMA. Threat: homoglyph / case / whitespace look-alikes of a real tool name."""
    h = ready()
    cases = [("cad_list_document", "E_UNKNOWN_TOOL"), ("cad_list_documents2", "E_UNKNOWN_TOOL"), ("cad_list_documents ", "E_SCHEMA"),
             ("CAD_LIST_DOCUMENTS", "E_SCHEMA"), ("cad_list_d\u043ecuments", "E_SCHEMA"), ("cad-list-documents", "E_SCHEMA"), ("", "E_SCHEMA")]  # fmt: skip
    for seq, (name, expected) in enumerate(cases, start=1):
        assert code_of(h.send(h.frame(request(seq, name)))) == expected, name
    assert h.spies.started == []


# --------------------------------------------------------------------------- concurrency, time, cancellation (PT-22 .. PT-27)
def test_pt22_second_connection_model_and_enable_state():
    """Requirement: PT-22, E_BUSY_CLIENT, E_CONNECTOR_DISABLED. Threat: connection hijack by a second client. MODEL ONLY: the OS refusal is simulated."""
    h = ready()
    with pytest.raises(ProtocolError) as busy:
        h.connector.accept(PEER)
    assert busy.value.code == "E_BUSY_CLIENT"
    assert parse_tagged(h.send(h.frame(ping(1))))[0]["type"] == "pong", "the first connection is unaffected"
    h.session.disconnect()
    assert h.connector.accept(PEER).state == "AWAIT_HELLO"
    h.connector.disable()
    with pytest.raises(ProtocolError) as off:
        h.connector.accept(PEER)
    assert off.value.code == "E_CONNECTOR_DISABLED"


def test_pt23_only_one_request_in_flight_and_control_messages_still_work():
    """Requirement: PT-23, AC-29, E_BUSY. Threat: pipelining / request flooding of the main-thread executor."""
    h = ready()
    assert h.send(h.frame(request(1, "cad_slow_read"))) == b""
    busy = parse_tagged(h.send(h.frame(request(2, "cad_list_documents"))))[0]
    assert busy["error"]["code"] == "E_BUSY" and busy["error"]["retry_after_ms"] == 200
    assert parse_tagged(h.send(h.frame(ping(3))))[0]["type"] == "pong"
    for _ in range(10):
        answer = h.session.pump()
        if answer:
            break
    assert parse_tagged(answer)[0]["ok"] is True and h.spies.started == ["cad_slow_read"]


def test_pt24_deadline_aborts_work_at_a_slice_boundary():
    """Requirement: PT-24, AC-26, E_TIMEOUT. Threat: unbounded work holding the AutoCAD main thread (hang)."""
    h = ready()
    start = h.clock.now
    assert h.send(h.frame(request(1, "cad_slow_read", args={"steps": 50, "cost_ms": 100}, deadline_ms=100))) == b""
    answer = b""
    for _ in range(20):
        answer = h.session.pump()
        if answer:
            break
    assert code_of(answer) == "E_TIMEOUT" and h.spies.aborted == 1
    assert h.clock.now - start <= 0.1 + 0.2 + 1e-9, "stopped within the deadline plus at most two slices"
    assert parse_tagged(h.send(h.frame(request(2))) or h.session.pump())[0]["ok"] is True, "the connector keeps serving"


def test_pt25_cancel_aborts_the_running_request_only():
    """Requirement: PT-25, AC-31, E_CANCELLED. Threat: stuck work that cannot be stopped; cancel aimed at another request."""
    h = ready()
    assert h.send(h.frame(request(1, "cad_slow_read", args={"steps": 50}, n=1))) == b""
    assert h.session.pump() == b""
    assert h.send(h.frame({"id": uuid(900), "seq": 2, "target": uuid(424242), "type": "cancel", "v": 3})) == b""
    assert h.session.pump() == b"" and h.spies.aborted == 0, "an unknown target is ignored (and audited)"
    assert any(r.get("type") == "cancel_ignored" for r in h.connector.audit.records)
    assert h.send(h.frame({"id": uuid(901), "seq": 3, "target": uuid(2001), "type": "cancel", "v": 3})) == b""
    answer = h.session.pump()
    assert code_of(answer) == "E_CANCELLED" and h.spies.aborted == 1 and parse_tagged(answer)[0]["id"] == uuid(2001)
    assert parse_tagged(h.send(h.frame(request(4))) or h.session.pump())[0]["ok"] is True


def test_pt26_heartbeat_loss_closes_and_aborts_work():
    """Requirement: PT-26, AC-30, L-12, SD-10a. Threat: half-dead peer keeping the only connection slot and a pending task."""
    h = ready()
    h.send(h.frame(request(1, "cad_slow_read", args={"steps": 99})))
    h.clock.advance(14)
    assert h.session.tick() == b"" and not h.session.closed
    assert parse_tagged(h.send(h.frame(ping(2))))[0]["type"] == "pong"  # activity resets the counter
    h.clock.advance(16)
    assert h.session.tick() == b"" and h.session.closed and h.spies.aborted == 1 and h.session.end_cause == "heartbeat_lost"
    assert h.connector.accept(PEER).state == "AWAIT_HELLO", "a new handshake is possible immediately"


def test_pt27_restart_creates_a_new_session_and_old_identifiers_are_useless():
    """Requirement: PT-27, AC-30. Threat: session resumption / identifier reuse after a restart."""
    clock, spies = FakeClock(), Spies()
    connector = make_connector(clock, DetRng(b"c"), spies)
    ids = []
    first = None
    for n in range(1, 201):
        session = connector.accept(PEER)
        hello = hello_message(n.to_bytes(32, "big"))
        ack = parse(session.receive(encode_frame(hello)))[0]
        first = first or (hello, ack)
        ids.append(ack["session_id"])
        session.disconnect()
    assert len(set(ids)) == 200, "session identifiers are never reused"
    session = connector.accept(PEER)
    ack2 = parse(session.receive(encode_frame(hello_message((999).to_bytes(32, "big")))))[0]
    old_hello, old_ack = first
    out = session.receive(encode_frame(auth_message(old_ack, proofs_for(old_hello, old_ack)[2])))
    assert out == b"" and session.close_code == "E_AUTH" and ack2["session_id"] not in ids


def test_pt28_stale_discovery_record_and_backoff_schedule():
    """Requirement: PT-28, AC-30, AC-53, K-4, K-2, KY-01, E_CONNECTOR_UNAVAILABLE. Threat: connecting to a stale/crashed instance; retry storms."""
    good = {"build": "0.0.0", "key_b64u": b64u_encode(KEY), "pid": 1717, "pipe": "ccb-v3-0123456789abcdef", "started_utc": "2026-12-01T08:00:00Z", "v": 3}

    def lookup(pid):
        return "2026-12-01T08:00:00Z" if pid == 1717 else None

    assert check_connection_info(dict(good), lookup) == KEY
    for patch in ({"pid": 1}, {"started_utc": "2026-12-01T08:00:01Z"}, {"pipe": "ccb-v1-0123456789abcdef"}, {"pipe": "ccb-v2-0123456789abcdef"}, {"pipe": "ccb-v3-XYZ"}, {"v": 1}, {"v": 2},
                  {"v": 3.0}, {"v": True}, {"v": "3"}, {"key_b64u": "AAAA"}, {"pid": "1717"}, {"extra": 1}, {"key_b64u": b64u_encode(bytes(32))},
                  {"key_b64u": b64u_encode(bytes([255]) * 32)}, {"key_b64u": b64u_encode(bytes([0x5A]) * 32)}):  # fmt: skip
        with pytest.raises(ProtocolError) as err:
            check_connection_info({**good, **patch}, lookup)
        assert err.value.code == "E_CONNECTOR_UNAVAILABLE", patch
    with pytest.raises(ProtocolError):
        check_connection_info({k: v for k, v in good.items() if k != "build"}, lookup)
    assert [round(backoff_delay(a, 0.5), 6) for a in range(8)] == [1, 2, 4, 8, 16, 32, 60, 60]
    for attempt in range(8):
        base = min(60, 2**attempt)
        assert abs(backoff_delay(attempt, 0.0) - base * 0.8) < 1e-9 and abs(backoff_delay(attempt, 0.999999) - base * 1.2) < 1e-3


def test_pt29_named_pipe_squatting_is_not_testable_with_a_fake_peer():
    """Requirement: PT-29, E_PIPE_SQUATTED (NOT TESTABLE here: needs Windows named pipes; deferred to G1B/G2 - this test only pins that no pipe code exists). Threat: pipe squatting."""
    assert MESSAGES["E_PIPE_SQUATTED"], "only the stable error code exists in G1A; no pipe code exists"
    import claude_cad_bridge.ipc_protocol as package

    assert "pipe" not in " ".join(m for m in dir(package) if not m.startswith("_")).lower()


# --------------------------------------------------------------------------- limits, audit, peer model, targets (PT-30 .. PT-35)
def test_pt30_truncation_cursor_binding_and_response_cap():
    """Requirement: PT-30, AC-51, CTL-15, E_LIMIT, E_DOC_CHANGED. Threat: oversized results; cursor reuse across documents/arguments."""
    items = [{"handle": f"{i:04X}", "kind": "LINE"} for i in range(100)]
    binding = b"session|d-0001|cad_page_read|args|v1"
    page, truncated, cursor = page_items(items, 300, binding)
    assert truncated and cursor and len(canonical_bytes(page)) <= 300
    seen = list(page)
    while cursor:
        start = read_cursor(cursor, binding, len(items))
        page, truncated, cursor = page_items(items, 300, binding, start)
        assert len(canonical_bytes(page)) <= 300
        seen += page
    assert seen == items
    forged = make_cursor(5, b"other")
    for bad in (forged, make_cursor(10**6, binding), cursor_tamper(make_cursor(5, binding)), "AAAA", ""):
        with pytest.raises(ProtocolError) as err:
            read_cursor(bad, binding, len(items))
        assert err.value.code == "E_DOC_CHANGED"
    with pytest.raises(ProtocolError) as big:
        page_items([{"blob": "x" * 500}], 100, binding)
    assert big.value.code == "E_LIMIT"
    h = Harness(max_frame=1024)  # the session never emits a frame above its cap
    h.handshake()
    _, ok, message = h.call("cad_big_read")
    assert ok is False and message["error"]["code"] == "E_LIMIT"
    text, changed = sanitize_text("A\u202eB\u200bC\x00D\u2066" + "z" * 5000)
    assert text.startswith("ABCD") and len(text) == 4096 and changed


def cursor_tamper(cursor: str) -> str:
    return cursor[:-1] + ("A" if cursor[-1] != "A" else "B")


def test_pt31_audit_failure_refuses_the_operation_before_execution():
    """Requirement: PT-31, AC-40, CTL-19, E_AUDIT_UNAVAILABLE. Threat: un-audited reads (audit disabled by filling the disk, revoking rights)."""
    state = {"fail": False}

    def sink(_line: str) -> None:
        if state["fail"]:
            raise OSError("disk full")

    h = Harness(audit_sink=sink)
    h.handshake()
    assert h.call("cad_list_documents")[1] is True
    state["fail"] = True
    _, ok, message = h.call("cad_list_documents")
    assert ok is False and message["error"]["code"] == "E_AUDIT_UNAVAILABLE"
    assert h.spies.started == ["cad_list_documents"] and h.session.handled_requests == 1, "the refused request never started"


def test_pt32_peer_identity_checks_are_modelled_as_heuristics():
    """Requirement: PT-32, CTL-10, E_CLIENT_REJECTED. Threat: a different process presenting as the MCP server. MODEL: the OS facts are injected; they are not verified."""
    for overrides in ({"expected_image": "D:/other/python.exe"}, {"expected_cmdline_part": "-m something.else"}):
        h = Harness(**overrides)
        assert h.send(encode_frame(hello_message(bytes([1]) * 32))) == b"" and h.session.close_code == "E_CLIENT_REJECTED"
    h = Harness()
    assert h.send(encode_frame(hello_message(bytes([2]) * 32, pid=9999))) == b"" and h.session.close_code == "E_CLIENT_REJECTED"
    ok = Harness(expected_image=PEER.image, expected_cmdline_part="-m claude_cad_bridge.server")
    assert parse(ok.send(encode_frame(hello_message(bytes([3]) * 32))))[0]["type"] == "hello_ack"


def test_pt33_tv02_canonicalisation_and_hash_vectors():
    """Requirement: PT-33, AC-05, TV-02, TV-04. Threat: canonicalisation drift that would make hashes/approvals ambiguous."""
    binding = {"connector_build": "0.0.0-spec", "doc": {"fingerprint": "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f", "session_id": "d-0001", "version": "a1b2c3d4-0000-4000-8000-00000000abcd"},
               "expires_at": "2026-12-01T09:02:00Z", "operation": {"name": "illustrative_move", "version": 1}, "params": {"dx": "1.500000000", "dy": "0.000000000", "dz": "0.000000000"},
               "protocol": 1, "targets": [{"handle": "2A3F", "state_hash": hashlib.sha256(b"entity-2A3F-state").hexdigest()}, {"handle": "2A40", "state_hash": hashlib.sha256(b"entity-2A40-state").hexdigest()}]}  # fmt: skip
    canon = canonical_bytes(binding)
    assert canon == json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() and len(canon) == 542
    digest = hashlib.sha256(b"CCB-PAYLOAD-V1\n" + canon).hexdigest()
    assert digest == "3ccdcec2337054efd08229d0ddf3b6569047de4281287b826f9c4e5b6531f770"
    shuffled = dict(reversed(list(binding.items())))
    assert canonical_bytes(shuffled) == canon, "key order never changes the canonical form"
    binding["params"]["dx"] = "1.500000001"
    assert hashlib.sha256(b"CCB-PAYLOAD-V1\n" + canonical_bytes(binding)).hexdigest() != digest
    for bad in (float("nan"), float("inf"), 1.5, 3.0):
        with pytest.raises(ProtocolError):
            canonical_bytes({"x": bad})


def test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing():
    """Requirement: PT-34, CTL-15, E_INTERNAL. Threat: information disclosure through error text (paths, exception messages, injected strings)."""
    h = Harness()
    h.handshake()
    _, ok, message = h.call("cad_boom")
    assert ok is False and message["error"] == {"code": "E_INTERNAL", "message": MESSAGES["E_INTERNAL"]}
    assert CANARY not in json.dumps(message) and all(CANARY not in line for line in h.connector.audit.lines())
    raw = ready()
    reply = parse_tagged(raw.send(raw.frame(request(1, id="<script>alert(1)</script>"))))[0]
    assert reply["id"] is None and "script" not in json.dumps(reply)
    for code, text in MESSAGES.items():
        assert text.isascii() and len(text) <= 120 and CANARY not in text, code


def test_pt35_build_target_mismatch_refuses_enable():
    """Requirement: PT-35, AC-82, CTL-13, E_TARGET_MISMATCH. Threat: loading a .NET 8 build into a .NET 10 host (fail closed)."""
    clock, spies = FakeClock(), Spies()
    from claude_cad_bridge.ipc_protocol.session import Connector, ConnectorConfig

    connector = Connector(ConnectorConfig(key=KEY, pid=CONNECTOR_PID, clock=clock, utc_now=lambda: "2026-12-01T09:00:00Z", rng=DetRng(b"x"), target_dotnet_major=8))
    with pytest.raises(ProtocolError) as err:
        connector.enable(10)
    assert err.value.code == "E_TARGET_MISMATCH" and not connector.enabled
    with pytest.raises(ProtocolError) as off:
        connector.accept(PEER)
    assert off.value.code == "E_CONNECTOR_DISABLED"
    connector.enable(8)
    assert connector.enabled and spies.started == []


# --------------------------------------------------------------------------- additional lifecycle properties
def test_read_only_violation_latch_disables_the_connector():
    """Requirement: CTL-17, AC-16, SD-08, E_UNEXPECTED_MODIFICATION. Threat: a read path that changed the database must stop the connector."""
    h = Harness()
    h.handshake()
    rid, frame = h.client.request("cad_latch", "READ", {})
    answer = h.send(frame) or h.session.pump()  # the answer (O-1), then an explicit FIN(fault): the session is never ended silently
    out, events = h.client.receive(answer)
    response = [e for e in events if e[0] == "response" and e[1] == rid][0]
    assert response[2] is False and response[3]["error"]["code"] == "E_UNEXPECTED_MODIFICATION" and ("shutdown", "fault") in events
    assert not h.connector.enabled and h.client.outcomes[rid] == "ANSWERED_ERROR:E_UNEXPECTED_MODIFICATION"
    assert h.session.receive(out) == b"" and h.session.closed and h.session.end_result == "graceful" and h.client.end_result == "graceful"
    with pytest.raises(ProtocolError):
        h.connector.accept(PEER)


def test_tool_level_errors_are_passed_through_with_fixed_text():
    """Requirement: E_DOC_CLOSED, E_DOC_NOT_FOUND, PROTOCOL 9. Threat: handler errors must keep the session usable and must not alter the message text."""
    h = Harness()
    h.handshake()
    for tool, code in (("cad_docgone", "E_DOC_CLOSED"), ("cad_nodoc", "E_DOC_NOT_FOUND")):
        _, ok, message = h.call(tool)
        assert ok is False and message["error"] == {"code": code, "message": MESSAGES[code]} and not h.session.closed


def test_idle_auto_disable_after_an_hour_without_requests():
    """Requirement: CTL-07, PROTOCOL 6 (idle), SD-02, E_SHUTDOWN. Threat: a forgotten, still-enabled connector keeping drawing access open."""
    h = Harness()
    h.handshake()
    h.clock.advance(3599)
    h.client.receive(h.send(h.client.ping()[1]))  # pings do not count as work (the pong is delivered: a dropped frame would break the counter)
    assert h.session.tick() == b"" and not h.session.closed
    h.clock.advance(2)
    out = h.session.tick()
    assert parse_tagged(out)[0]["type"] == "shutdown" and parse_tagged(out)[0]["reason"] == "disabled" and not h.connector.enabled
    assert not h.session.closed and h.session.tx_state == "FIN_SENT", "the session ends when the client's FIN is also in"
    back, events = h.client.receive(out)
    assert ("shutdown", "disabled") in events and h.client.tx_state == "FIN_SENT"
    assert h.session.receive(back) == b"" and h.session.closed and h.session.end_result == "graceful"


def test_replay_set_is_bounded(monkeypatch):
    """Requirement: PROTOCOL 8.1 (refinement), E_LIMIT. Threat: memory growth through an unbounded set of remembered ids."""
    import claude_cad_bridge.ipc_protocol.session as session_module

    monkeypatch.setattr(session_module, "MAX_SEEN_IDS", 5)
    h = ready()
    for seq in range(1, 6):
        assert parse_tagged(h.send(h.frame(ping(seq))))[0]["type"] == "pong"
    fatal(h, h.send(h.frame(ping(6))), "E_LIMIT")


def test_connector_disable_notifies_the_client_and_ends_gracefully():
    """Requirement: CTL-30, PROTOCOL 5 (shutdown), SD-02, E_SHUTDOWN. Threat: kill switch must reach a connected client and stop the session."""
    h = Harness()
    h.handshake()
    notice = h.connector.disable("disabled")
    reply, events = h.client.receive(notice)
    assert ("shutdown", "disabled") in events and not h.session.closed, "the connector waits for the client's FIN"
    assert h.session.receive(reply) == b"" and h.session.closed and h.client.closed and h.session.end_result == h.client.end_result == "graceful"


@pytest.mark.parametrize(("patch", "code"), [({"v": [True]}, "E_SCHEMA"), ({"client": {"name": "claude-cad-bridge-server", "pid": True, "version": "0.1.0"}}, "E_SCHEMA"),
                                             ({"v": [1.0]}, "E_BAD_JSON"), ({"v": [3.0]}, "E_BAD_JSON"), ({"v": ["1"]}, "E_SCHEMA")])  # fmt: skip
def test_booleans_floats_and_strings_are_never_accepted_as_integers(patch, code):
    """Requirement: PT-10, PT-11, L-10, N-8 (v is the integer token 3), E_SCHEMA, E_BAD_JSON. Threat: type confusion (Python treats True as 1; JSON 1.0 and "1" are not integers)."""
    h = Harness()
    message = {**hello_message(bytes([4]) * 32), **patch}
    assert h.send(raw_frame(wire_bytes(message))) == b"" and h.session.close_code == code and h.session.state == "CLOSED"


def test_l05_handshake_must_complete_within_five_seconds():
    """Requirement: L-05, PROTOCOL 3. Threat: connection-slot exhaustion by a client that never finishes the handshake (pre-auth slow-loris)."""
    silent = Harness()
    silent.clock.advance(4.9)
    assert silent.session.tick() == b"" and not silent.session.closed
    silent.clock.advance(0.2)
    assert silent.session.tick() == b"" and silent.session.closed and silent.session.close_code == "E_AUTH"
    half = Harness()
    parse(half.send(encode_frame(hello_message(bytes([6]) * 32))))
    half.clock.advance(5.1)
    assert half.session.tick() == b"" and half.session.closed and half.connector.accept(PEER).state == "AWAIT_HELLO"
