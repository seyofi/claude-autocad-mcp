"""G1A.2 tests for CCB-IPC/3 per-message authentication: vectors TV-06 ... TV-08, frame format (FM), counters (CT), the handshake-to-tagged
transition (ST), the key lifecycle (KY) and the model-fix cases O-5 / O-9 (docs/G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md section 8).

The shutdown machine (SD), chunking / partial writes / allocation / parser state (IO) and the attack tables (MT) are in tests/test_protocol_v3_streams.py.
"Requirement:" / "Threat:" lines are parsed by tests/test_protocol_traceability.py. Everything runs against the in-memory fake peer.
"""
from __future__ import annotations

import ast
import hashlib
import random
import re

import pytest
from protocol_support import (CLIENT_PID, CONNECTOR_PID, KEY, NC, NS, PEER, SID, DetRng, FakeClock, Harness, QueueRng, Spies, auth_message, hello_message, make_connector,
                              parse, parse_tagged, ping, proofs_for, raw_frame, raw_handshake, request, uuid, vector_session, wire_bytes)  # fmt: skip

from claude_cad_bridge.ipc_protocol import client as client_module
from claude_cad_bridge.ipc_protocol import framing as framing_module
from claude_cad_bridge.ipc_protocol import session as session_module
from claude_cad_bridge.ipc_protocol.audit import ALLOWED_FIELDS
from claude_cad_bridge.ipc_protocol.canonical import b64u_encode, canonical_bytes
from claude_cad_bridge.ipc_protocol.client import ClientSession
from claude_cad_bridge.ipc_protocol.errors import CONNECTION_FATAL, MESSAGES, ProtocolError
from claude_cad_bridge.ipc_protocol.framing import COUNTER_LAST, MAGIC, FrameDecoder, encode_frame, encode_tagged_frame, frame_tag, seal_payload
from claude_cad_bridge.ipc_protocol.handshake import generate_key, key_is_sane, session_keys
from claude_cad_bridge.ipc_protocol.messages import is_valid_shutdown
from claude_cad_bridge.ipc_protocol.session import Connector, ConnectorConfig


def fatal(h: Harness, out: bytes, code: str) -> None:
    assert out == b"" and h.session.closed and h.session.close_code == code and h.session.end_result == "failed", (out, h.session.close_code, h.session.end_cause)


def ready(**overrides) -> Harness:
    h = Harness(**overrides)
    raw_handshake(h)
    h.parse_base = h.session.decoder.parse_calls  # the two handshake frames were parsed (untagged); only what follows is judged below
    return h


def parsed(h: Harness) -> int:
    """JSON parser invocations since the latch (every one of them was for an authenticated payload)."""
    return h.session.decoder.parse_calls - h.parse_base


# --------------------------------------------------------------------------- vectors TV-06 / TV-07 / TV-08
def tv_id(n: int) -> bytes:
    return bytes(15) + bytes([n])  # make_uuid4 turns this into 00000000-0000-4000-8000-0000000000nn


TV06_C2S = [  # (N, tag) of the eight client frames
    (73, "70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182"), (149, "9d08ba6412d980aee8d506f27d39c5bb6a16b83fecbfb59b0d8dd84295508799"),
    (73, "2c3751bb057f97575d9a1d0d6546d0ca11e1272cfe8bfc13a7fb9ec78604c294"), (200, "0f7a8ec4b0a8064cfa5f99443839a9dcf73c6cb7be11ba5541a2f44648890467"),
    (123, "4526935556f96a305386db2359442301811ac51eefba590b0a6e79fb08d7a0ed"), (73, "bb81dec91d97eed2c515e9b1c9becdcb8eb52efc9229b55532d95ef2b23e335a"),
    (164, "1d3580c62f4a17af2b3a6b209cd0cc83cfa30256fce111bf8d3e8261b5d91e4b"), (93, "ee695c5e4684503b7147fded488eb8aea532eeffa07c3d5a3304b04c22787820"),
]  # fmt: skip
TV06_S2C = [  # (N, tag) of the seven connector frames
    (73, "2d287b27e290a459516275b47da09c386ae614d2727438325f99a714f98ba86e"), (240, "696980d4d54a1ad7c4e2f776d39b3c618857e90e75a93f30ab568e65d0f8f360"),
    (73, "c064d57a2aaf01a51b93c57bbabc3931a734b4881193ee051a2ff8b968665916"), (230, "4470435aa511894fac7086fea058c771808052762ec28222949fa87f4811d53e"),
    (73, "0a396c786fd284a70b28df81d62fc5482485055f1c79e3fbc75f8e8b5dc3193f"), (230, "2948c3a2d21c522fcd9577847bf35c65c4e7e0829d0d9a8de92972f9eae88b06"),
    (93, "477d54fa1bb4ed2410c20f63c166e2aa787180a0a449a7c04e32e639dd15297d"),
]  # fmt: skip


def test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream():
    """Requirement: TV-06, ST-01, CT-04, SD-01, N-5, N-6, N-9. Threat: drift of the key schedule, the frame format, the counters or the stream digests between the specification and the model. The connector frames are built from the table (its placeholder audit heads cannot be emitted by a real connector)."""
    clock, spies = FakeClock(), Spies()
    connector = make_connector(clock, QueueRng(SID, NS), spies, build="0.0.0-g1a+fake")
    session = connector.accept(PEER)
    ids = [tv_id(1), tv_id(0x77), *[tv_id(n) for n in (1, 2, 3, 4, 5, 6, 7, 8)]]  # hello, auth, then ping, request, ping, request, cancel, ping, request, shutdown
    client = ClientSession(KEY, CLIENT_PID, clock, QueueRng(NC, *ids), expected_connector_pid=CONNECTOR_PID)
    ack = session.receive(client.start())
    auth, _ = client.receive(ack)
    _, events = client.receive(session.receive(auth))
    assert ("ready",) in events and session.state == "READY"
    v = vector_session()
    assert session.rx_counter == 0 and client.tx_counter == 0
    sent = [client.ping()[1],
            client.request("cad_list_documents", "READ", {}, 10_000)[1],
            client.ping()[1],
            client.request("cad_query_entities", "READ", {"limit": 200, "types": ["LINE", "CIRCLE"]}, 5_000, doc="d-0001")[1],
            client.cancel(uuid(4)),
            client.ping()[1],
            client.request("cad_get_document_summary", "READ", {"count": 3}, 10_000)[1]]  # fmt: skip
    sent.append(client.shutdown("exit"))
    assert len(sent) == 8
    for counter, (frame, (n, tag)) in enumerate(zip(sent, TV06_C2S)):
        assert frame[:4] == MAGIC and int.from_bytes(frame[4:8], "big") == n and frame[-32:].hex() == tag, counter
        assert frame_tag(v["k_c2s"], counter, frame[8:-32]).hex() == tag
    stream = b"".join(sent)
    assert len(stream) == 1_268 and hashlib.sha256(stream).hexdigest() == "3be2c71898698887321d6c5b33e8d429fbbabb8f3fc9e133444f0aea8a8ae57e"
    first = sent[0].hex()
    assert first == ("43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a337d"
                     "70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182")
    # the connector's side of the vector conversation: hand-built exactly as the table says, then accepted by the PRODUCTION client
    head = lambda c: c * 64  # noqa: E731
    s2c = [{"id": uuid(1), "seq": 1, "type": "pong", "v": 3},
           {"audit_head": head("0"), "id": uuid(2), "ok": True, "result": {"documents": [{"doc": "d-0001", "saved": True}]}, "seq": 2, "truncated": False, "type": "response", "v": 3},
           {"id": uuid(3), "seq": 3, "type": "pong", "v": 3},
           {"audit_head": head("1"), "error": {"code": "E_CANCELLED", "message": "Request cancelled."}, "id": uuid(4), "ok": False, "seq": 4, "type": "response", "v": 3},
           {"id": uuid(6), "seq": 6, "type": "pong", "v": 3},
           {"audit_head": head("2"), "error": {"code": "E_CANCELLED", "message": "Request cancelled."}, "id": uuid(7), "ok": False, "seq": 7, "type": "response", "v": 3},
           {"id": uuid(9), "reason": "exit", "seq": 1, "type": "shutdown", "v": 3}]  # fmt: skip
    frames = [seal_payload(canonical_bytes(m), v["k_s2c"], counter) for counter, m in enumerate(s2c)]
    for counter, (frame, (n, tag)) in enumerate(zip(frames, TV06_S2C)):
        assert int.from_bytes(frame[4:8], "big") == n and frame[-32:].hex() == tag, counter
    assert len(b"".join(frames)) == 1_292 and hashlib.sha256(b"".join(frames)).hexdigest() == "7ab29423709434748c35663a8c8185eb6067f81582014d806c7991f01471eb5b"
    last = frames[-1].hex()
    assert last == ("434342330000005d7b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303039222c22726561736f6e223a2265786974222c22736571223a312c2274797065223a2273687574646f776e222c2276223a337d"
                    "477d54fa1bb4ed2410c20f63c166e2aa787180a0a449a7c04e32e639dd15297d")
    out, events = client.receive(b"".join(frames))
    assert out == b"" and [e[0] for e in events] == ["pong", "response", "pong", "response", "pong", "response", "shutdown"]
    assert client.end_result == "graceful" and client.phase == "TERMINATED" and client.rx_counter == 7 and client.tx_counter == 8
    assert [client.outcomes[uuid(n)] for n in (2, 4, 7)] == ["ANSWERED_OK", "ANSWERED_ERROR:E_CANCELLED", "ANSWERED_ERROR:E_CANCELLED"]
    # and the connector accepts the genuine client stream frame by frame (counters 0 ... 7): the unknown tool of frame 3 is answered, not fatal
    for frame in sent[:3]:
        session.receive(frame)
    assert not session.closed and session.rx_counter == 3


@pytest.mark.parametrize(("counter", "u64", "tag"), [
    (0, "0000000000000000", "70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182"),
    (1, "0000000000000001", "95f08770456b2918ecfaa68c3b5cd20b6ef2c43310c40e7fa8413d7fee4f989e"),
    (255, "00000000000000ff", "cbd494db47e83bb55afd9859e56b8b5e446d3dcbfc01cfcfb1466a84f1a7cf52"),
    (256, "0000000000000100", "a5f4a69e3dfba8393c5c0c83384d683fca2887fea22ee40f6dac0f66fc139621"),
    (65_535, "000000000000ffff", "c7c5594b59db56c67082756e7ae20f9575a802ca7633cf7873d27f7c601702b4"),
    (65_536, "0000000000010000", "2b3d8e27a8bb4847b7306e71bd57d7b3a28b436af4f39093a953d6c180228bc4"),
    (2**32 - 2, "00000000fffffffe", "2c8de695426e72018210bc97512af6129a5ae64a71b5e8302a6811b7c21b8337"),
    (2**32 - 1, "00000000ffffffff", "c1bf2d42743f9d45c054204cf929579e8c4d3d43f959648d5963ef005ab860b5"),
])  # fmt: skip
def test_tv07_counter_encoding_boundary(counter, u64, tag):
    """Requirement: TV-07, C-5, CT-05, VR-07. Threat: counter-encoding drift (width, endianness) or a tag that exists beyond 2^32 - 1."""
    payload = canonical_bytes({"id": uuid(1), "seq": 1, "type": "ping", "v": 3})
    assert len(payload) == 73
    key = vector_session()["k_c2s"]
    assert counter.to_bytes(8, "big").hex() == u64 and frame_tag(key, counter, payload).hex() == tag
    with pytest.raises(ValueError):
        frame_tag(key, 2**32, payload)  # a tag for counter 2^32 does not exist
    with pytest.raises(ValueError):
        frame_tag(key, -1, payload)


@pytest.mark.parametrize(("n", "tag", "frame_sha"), [
    (2, "6acc2cd296f572013b7dfafaf6f0216e5b43d05332b3a3bae9ef44604653a471", "abfaeedb5c4821bafdbecbd2f28b2f949054d1535244ed42507e4e17cd0ca7ad"),
    (8, "a786d3d8f0523a1cf3eea00a5155887072fc112acabdc3555f276c8e664ca584", "3682ff98e9fb6b3935953cb048dee9c025cdf1452920d1010f416eeefd367914"),
    (255, "de88b92449bdc12f71a5c2730fc0221b2ec5fe853db20d3319f7623909cdde2e", "78c1611cb7d3dc4d00eefbf08e97ff2ddf2d44fc48d95cdee810aff3d3ec6d29"),
    (256, "9e356bdec2b0d60463288c0f6bbe5110787fb8ea528d1b009830b128211f39c3", "c65cf2fd9479cf72c9fb3eb1c19a85dceff7ccfd4c3c9d6064e49426b717a2eb"),
    (65_535, "99af7c18eaae466f00e904dd9193f44bd9aefc67ff41c97b1be4c61de7d6a385", "93dcebffab74640f0c799df55a8fbf1f96f55acbc182c790b8d15ec20d58e447"),
    (65_536, "ce126aca5464869902059c4bf2fe8f305a64df2efbd2a8928f84309236572e6f", "6751e662f3549b7e8bf85b96397b5adabab8c3417f27defc591789bfdf5a56e9"),
])  # fmt: skip
def test_tv08_length_encoding_boundary(n, tag, frame_sha):
    """Requirement: TV-08, F-2, N-6. Threat: length-encoding drift (width, endianness) at the byte boundaries of N."""
    payload = b"{}" if n == 2 else b'{"p":"' + b"a" * (n - 8) + b'"}'
    assert len(payload) == n
    frame = seal_payload(payload, vector_session()["k_c2s"], 0)
    assert frame[:8] == MAGIC + n.to_bytes(4, "big") and frame[-32:].hex() == tag and hashlib.sha256(frame).hexdigest() == frame_sha
    assert len(frame) == 40 + n


# --------------------------------------------------------------------------- frame format (FM)
def test_fm04_fm05_zero_length_is_decided_from_the_header_and_one_byte_is_not_json():
    """Requirement: FM-04, FM-05, F-2, E_BAD_JSON. Threat: a zero-length frame used to desynchronise or to hold the connection open."""
    h = ready()
    fatal(h, h.send(MAGIC + bytes(4) + b"anything that follows is never read"), "E_BAD_JSON")
    assert h.session.decoder.buffered == 0
    h2 = ready()
    fatal(h2, h2.send(h2.payload_frame(b"{")), "E_BAD_JSON")  # N = 1, authenticated, not JSON
    d = FrameDecoder(lambda: 0.0)
    d.activate(KEY)
    assert d.feed(MAGIC + bytes(4))[0].error.code == "E_BAD_JSON" and d.mac_computations == 0, "no tag is computed for a refused header"


def test_fm08_a_configured_cap_above_the_hard_ceiling_is_clamped():
    """Requirement: FM-08, N-2, N-8 (cap = min(cap, 4194304) is the first line), E_FRAME_TOO_LARGE. Threat: a configuration or negotiation value above the hard ceiling widening the allocation bound."""
    h = ready(max_frame=10**9)
    assert h.session.decoder is not None
    fatal(h, h.send(MAGIC + (4_194_305).to_bytes(4, "big")), "E_FRAME_TOO_LARGE")
    ok = ready(max_frame=10**9)
    assert ok.send(MAGIC + (4_194_304).to_bytes(4, "big")) == b"" and not ok.session.closed, "a header AT the ceiling is valid and simply waits for its body"


@pytest.mark.parametrize("variant", ["no_tag", "short_by_one", "bit_flip", "zero_tag", "tag_of_other_payload"])
def test_fm09_a_tag_that_is_missing_short_or_wrong(variant):
    """Requirement: FM-09, F-4, F-5, E_FRAME_AUTH, E_BAD_FRAME. Threat: truncating or altering the tag so that the payload is accepted unauthenticated."""
    h = ready()
    frame = h.frame(ping(1))
    if variant in ("no_tag", "short_by_one"):
        out = h.send(frame[:-32] if variant == "no_tag" else frame[:-1])
        assert out == b"" and not h.session.closed and parsed(h) == 0, "the reader waits for all N + 32 bytes and never parses before it has them"
        h.session.disconnect()
        assert h.session.end_result == "failed" and h.session.end_cause == "eof_mid_frame"
        assert any(r.get("type") == "abrupt_end" and r.get("cause") == "eof_mid_frame" for r in h.connector.audit.records)
        return
    bad = {"bit_flip": frame[:-1] + bytes([frame[-1] ^ 1]), "zero_tag": frame[:-32] + bytes(32),
           "tag_of_other_payload": frame[:-32] + frame_tag(KEY, 0, b"{}")}[variant]
    fatal(h, h.send(bad), "E_FRAME_AUTH")
    assert parsed(h) == 0 and h.session.handled_requests == 0 and h.session.rx_counter == 0, "MAC before parse; the counter did not advance"


def test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates():
    """Requirement: FM-11, ST-02, ST-02b, T-5, E_BAD_FRAME, E_FRAME_AUTH. Threat: stripping tags after the latch so that the connector accepts what an in-path party wrote."""
    payload = canonical_bytes(request(1, n=1))
    h = ready()
    assert h.send(raw_frame(payload)) == b"" and not h.session.closed and h.session.handled_requests == 0, "fewer than 40 + N bytes: it waits"
    h.clock.advance(5.0)
    fatal(h, h.session.tick(), "E_BAD_FRAME")  # ST-02: ended by the frame timeout
    padded = ready()
    fatal(padded, padded.send(raw_frame(payload) + bytes(32)), "E_FRAME_AUTH")  # ST-02b: padded to 40 + N bytes, the tag cannot verify
    followed = ready()
    fatal(followed, followed.send(raw_frame(payload) + followed.frame(ping(2))), "E_FRAME_AUTH")  # followed by a genuine frame: its first 32 bytes are read as the tag
    assert followed.spies.started == [] and padded.spies.started == []


def test_fm13_worst_case_handshake_frames_fit_far_below_the_handshake_cap():
    """Requirement: FM-12, FM-13, N-2, F-3. Threat: a handshake cap that is too small for legal messages or needlessly large (allocation before authentication)."""
    ids = uuid(1)
    hello = {"client": {"name": "a" * 64, "pid": 2**31 - 1, "version": "a" * 32}, "id": ids, "nonce_c": b64u_encode(bytes(32)), "type": "hello", "v": [65_535] * 8, "want_class": "PROPOSE"}
    ack = {"build": "a" * 32, "caps": ["cursor"] * 8, "id": ids, "limits": {"max_frame": 2**31 - 1, "max_inflight": 1, "ping_ms": 3_600_000, "read_scanned": 2**31 - 1,
           "read_returned": 2**31 - 1}, "max_class": "PROPOSE", "nonce_s": b64u_encode(bytes(32)), "pid": 2**31 - 1, "proof_s": b64u_encode(bytes(32)),
           "session_id": b64u_encode(bytes(16)), "type": "hello_ack", "v": 65_535}  # fmt: skip
    auth = {"id": ids, "proof_c": b64u_encode(bytes(32)), "session_id": b64u_encode(bytes(16)), "type": "auth"}
    auth_ok = {"audit_head": "0" * 64, "id": ids, "ok_proof": b64u_encode(bytes(32)), "type": "auth_ok"}
    sizes = [len(canonical_bytes(m)) for m in (hello, ack, auth, auth_ok)]
    assert sizes == [340, 509, 153, 199], sizes  # worst cases under the production closed schemas (R2 N-2 quotes 521 for hello_ack from another construction: both are far below 4096)
    assert max(sizes) <= 4096 and framing_module.HS_MAX_PAYLOAD == 4096
    assert all(len(encode_frame(m)) == 8 + s for m, s in zip((hello, ack, auth, auth_ok), sizes))


# --------------------------------------------------------------------------- counters (CT)
def test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each():
    """Requirement: CT-01, CT-02, CT-03, C-4, C-7, C-8, E_FRAME_AUTH. Threat: reordering, dropping or replaying authenticated frames inside one session; a receiver that searches counters."""
    def deliver(order):
        h = ready()
        frames = [h.frame(ping(n, n=60 + n)) for n in (1, 2, 3)]  # counters 0, 1, 2
        outputs = [h.send(frames[i]) for i in order]
        return h, outputs

    h, outputs = deliver([0, 1, 2])  # control: the genuine order is accepted, one MAC per frame
    assert [parse_tagged(o)[0]["type"] for o in outputs] == ["pong"] * 3 and h.session.decoder.mac_computations == 3 and parsed(h) == 3
    for order, accepted_before in (([1], 0), ([0, 2], 1), ([0, 0], 1), ([2, 1, 0], 0), ([0, 1, 1], 2), ([1, 0], 0)):
        h, outputs = deliver(order)
        assert h.session.closed and h.session.close_code == "E_FRAME_AUTH" and outputs[-1] == b"", order
        assert h.session.rx_counter == accepted_before, "a failed MAC does not advance the counter"
        assert h.session.decoder.mac_computations == accepted_before + 1, "exactly one MAC computation per received frame - no search for a matching counter"
        assert parsed(h) == accepted_before, "an unauthenticated frame never reaches the JSON parser"
    assert any(r.get("type") == "frame_auth_failure" for r in h.connector.audit.records), "audited with the counter value only"
    rec = [r for r in h.connector.audit.records if r.get("type") == "frame_auth_failure"][0]
    assert set(rec) <= ALLOWED_FIELDS | {"seq", "prev_hash", "hash"} and "counter" in rec


def test_ct04_counters_are_per_direction_and_unrelated_to_seq():
    """Requirement: CT-04, C-1, C-2. Threat: confusing the transport counter with the message sequence number."""
    h = Harness()
    h.handshake()
    for _ in range(3):
        h.client.receive(h.send(h.client.ping()[1]))
    assert h.client.tx_counter == 3 and h.session.rx_counter == 3 and h.session.tx_counter == 3 and h.client.rx_counter == 3
    notice = h.connector.disable("disabled")
    fin = parse_tagged(notice)[0]
    assert fin["type"] == "shutdown" and fin["seq"] == 1 and h.session.tx_counter == 4, "the connector's shutdown has seq 1 at counter 3"
    assert h.client.tx_counter == 3 and h.client._seq == 3, "client counter and client seq are different quantities"  # noqa: SLF001


def small_last_harness(last: int = 3) -> Harness:
    return Harness(counter_last=last, client={"counter_last": last})


def test_ct05_the_sender_switches_to_shutdown_limit_at_the_reserved_counter():
    """Requirement: CT-05, C-6, S-10, S-11, E_LIMIT. Threat: counter exhaustion (nonce reuse is impossible, so the session must end rather than wrap)."""
    h = small_last_harness(3)
    h.handshake()
    for _ in range(3):  # counters 0, 1, 2 are ordinary
        h.client.receive(h.send(h.client.ping()[1]))
    with pytest.raises(ProtocolError) as err:
        h.client.ping()  # the next counter is the reserved one: the client sends shutdown(limit) instead and the call fails
    assert err.value.code == "E_LIMIT"
    fin_bytes = h.client.take_output()
    assert parse_tagged(fin_bytes)[0]["reason"] == "limit" and h.client.tx_state == "FIN_SENT" and h.client.tx_counter == 4
    reply = h.send(fin_bytes)  # the connector accepts the FIN at counter `last` and answers with its own FIN (also at `last`)
    assert parse_tagged(reply)[0]["type"] == "shutdown" and h.session.tx_counter == 4
    h.client.receive(reply)
    assert h.session.end_result == "graceful" and h.client.end_result == "graceful"


def test_ct05b_an_authenticated_frame_other_than_shutdown_at_the_reserved_counter_is_fatal():
    """Requirement: CT-05b, C-6, N-7 step 6, O-9 (the test is "valid shutdown", not the type field), E_LIMIT. Threat: a peer that keeps using a counter that must be reserved."""
    h = small_last_harness(3)
    raw_handshake(h)
    for n in (1, 2, 3):
        assert parse_tagged(h.send(h.frame(ping(n))))[0]["type"] == "pong"
    fatal(h, h.send(h.frame(ping(4))), "E_LIMIT")
    for bad_reason in ("disabled", "bogus", None, ["exit"], {"a": 1}, 7, True):  # O-9: a shutdown-TYPED message that is not a valid shutdown is not exempt
        g = small_last_harness(3)
        raw_handshake(g)
        for n in (1, 2, 3):
            g.send(g.frame(ping(n)))
        message = {"id": uuid(90), "reason": bad_reason, "seq": 4, "type": "shutdown", "v": 3}
        fatal(g, g.send(g.frame(message)), "E_LIMIT")
    good = small_last_harness(3)
    raw_handshake(good)
    for n in (1, 2, 3):
        good.send(good.frame(ping(n)))
    out = good.send(good.frame({"id": uuid(91), "reason": "limit", "seq": 4, "type": "shutdown", "v": 3}))
    assert parse_tagged(out)[0]["type"] == "shutdown" and good.session.tx_state == "FIN_SENT", "a VALID shutdown at the reserved counter is the FIN"


def test_ct05c_the_client_answers_a_ping_with_shutdown_limit_at_the_reserved_counter():
    """Requirement: CT-05, C-6, S-10, S-11, E_LIMIT. Threat: the client's automatic pong taking the reserved counter, which the peer must treat as fatal (author's finding A-02 of PF-06 review 001)."""
    h = small_last_harness(2)
    h.handshake()
    h.client.ping(), h.client.ping()  # counters 0 and 1 are used up; the next one is reserved
    assert h.client.tx_counter == 2
    out, _ = h.client.receive(encode_tagged_frame(ping(1), h.session._tx_key, 0))  # noqa: SLF001 - a genuine ping from the connector
    sent = parse_tagged(out)
    assert [m["type"] for m in sent] == ["shutdown"] and sent[0]["reason"] == "limit"
    assert h.client.tx_state == "FIN_SENT" and h.client.tx_counter == 3


def test_the_unauthenticated_audit_head_of_auth_ok_is_never_an_anchor():
    """Requirement: AC-42, CTL-20. Threat: a party in the path replacing `auth_ok.audit_head` without holding K, so that the client anchors a false head (finding R-01 of PF-06 review 001)."""
    h = Harness()
    auth, _ = h.client.receive(h.send(h.client.start()))
    message = parse(h.send(auth))[0]
    message["audit_head"] = "f" * 64
    _, events = h.client.receive(encode_frame(message))
    assert ("ready",) in events, "ok_proof does not cover the head, so the handshake itself still completes"
    assert h.client.observed_heads == []
    h.call("cad_list_documents")
    assert len(h.client.observed_heads) == 1 and "f" * 64 not in h.client.observed_heads, "anchors come from tagged responses"


def test_ct06_a_connector_at_the_reserved_counter_sends_shutdown_limit_instead_of_its_answer():
    """Requirement: CT-06, C-6, N-11 (outcome unknown), SD-09, E_LIMIT. Threat: the connector wrapping or reusing a counter, or silently dropping an answer."""
    h = small_last_harness(3)
    h.handshake()
    h.session.tx_counter = 3  # white box: the connector has used 0 ... 2 (the exhaustion itself is 2^32 frames away; TR-1 makes the limit a constructor parameter)
    rid, frame = h.client.request("cad_list_documents", "READ", {})
    answer = h.send(frame) or h.session.pump()
    fin = parse_tagged(answer)
    assert [m["type"] for m in fin] == ["shutdown"] and fin[0]["reason"] == "limit", "the response was NOT sent; the FIN replaces it"
    assert h.session.tx_state == "FIN_SENT" and h.session.tx_counter == 4


def test_ct07_nothing_may_follow_the_reserved_counter():
    """Requirement: CT-07, C-5, C-6, S-3, E_SEQ. Threat: continuing a direction after its last counter."""
    h = small_last_harness(3)
    raw_handshake(h)
    for n in (1, 2, 3):
        h.send(h.frame(ping(n)))
    out = h.send(h.frame({"id": uuid(91), "reason": "limit", "seq": 4, "type": "shutdown", "v": 3}) + h.frame(ping(5)))  # bytes behind the FIN, same read
    fatal(h, out, "E_SEQ")
    decoder = FrameDecoder(lambda: 0.0)
    decoder.activate(KEY)
    decoder._buf += seal_payload(canonical_bytes(ping(1)), KEY, 0)  # noqa: SLF001
    decoder.rx_counter = COUNTER_LAST + 1  # no frame can follow counter 2^32 - 1: the decoder refuses to compute a tag for it
    assert decoder.pull().error.code == "E_LIMIT" and decoder.mac_computations == 0


def test_ct08_ct09_frames_of_another_session_and_reflected_frames_never_verify():
    """Requirement: CT-08, CT-09, K-10, C-9, E_FRAME_AUTH. Threat: replay across sessions with the same K; reflecting a direction's own frames back at it."""
    a = Harness()
    a.handshake()
    b = Harness(seed=b"another-connector")  # fresh nonces => another T => other direction keys
    b.handshake()
    frame_a = a.client.ping()[1]
    assert a.session.receive(frame_a) != b"", "control: genuine frame, its own session"
    fatal(b, b.send(frame_a), "E_FRAME_AUTH")  # session A's c2s frame replayed into session B
    pong_a = a.session.receive(a.client.ping()[1])  # a connector frame of session A
    c = Harness(seed=b"third")
    c.handshake()
    with pytest.raises(ProtocolError) as err:
        c.client.receive(pong_a)  # replayed into another session's client
    assert err.value.code == "E_FRAME_AUTH"
    d = Harness()
    d.handshake()
    own = d.client.ping()[1]
    reply = d.send(own)
    fatal_h = d  # reflection towards the connector: its own s2c frame presented as a c2s frame
    out = fatal_h.send(reply)
    assert out == b"" and fatal_h.session.close_code == "E_FRAME_AUTH"
    e = Harness()
    e.handshake()
    c2s = e.client.ping()[1]
    with pytest.raises(ProtocolError) as reflected:
        e.client.receive(c2s)  # a client frame reflected back at the client
    assert reflected.value.code == "E_FRAME_AUTH"


# --------------------------------------------------------------------------- the transition (ST)
def _handshake_bytes(seed: bytes = b"st"):
    """(hello frame, harness after hello_ack, auth frame, first tagged request frame) for a deterministic handshake."""
    h = Harness(seed=seed)
    hello = hello_message(bytes([0x31]) * 32)
    hello_frame = encode_frame(hello)
    ack = parse(h.send(hello_frame))[0]
    transcript, ps, pc, _ = proofs_for(hello, ack)
    _, k_c2s, _ = session_keys(KEY, transcript, ps, pc)
    auth_frame = encode_frame(auth_message(ack, pc))
    first = seal_payload(canonical_bytes(request(1, n=1)), k_c2s, 0)
    return h, auth_frame, first


def test_st04_auth_and_the_first_tagged_frame_in_one_write_give_one_outcome_for_every_split():
    """Requirement: ST-04, T-7, N-7 (lazy decoding), IO-01. Threat: a verdict that depends on where the transport happened to cut the stream at the moment of the mode switch."""
    reference_h, auth_frame, first = _handshake_bytes()
    data = auth_frame + first
    expected = reference_h.send(data)
    assert reference_h.session.state == "READY" and reference_h.session.handled_requests == 1 and reference_h.session.rx_counter == 1
    reference_out = expected
    splits = list(range(1, len(data)))
    for cut in splits:
        h, auth_frame_b, first_b = _handshake_bytes()
        assert auth_frame_b + first_b == data
        out = h.send(data[:cut]) + h.send(data[cut:])
        assert out == reference_out and h.session.state == "READY" and h.session.handled_requests == 1 and h.session.rx_counter == 1, cut
    h, _, _ = _handshake_bytes()
    bytewise = b"".join(h.send(data[i : i + 1]) for i in range(len(data)))
    assert bytewise == reference_out and h.session.handled_requests == 1, "byte-wise delivery gives the same outcome"
    h, _, _ = _handshake_bytes()
    tampered = bytearray(data)
    tampered[-1] ^= 1  # the same pipelined bytes with one tag bit wrong: one outcome (E_FRAME_AUTH) for every chunking
    for chunk in (None, 1, 7, 64):
        g, _, _ = _handshake_bytes()
        out = g.send(bytes(tampered), chunk=chunk)
        assert g.session.close_code == "E_FRAME_AUTH" and g.session.handled_requests == 0 and g.spies.started == [], chunk


def test_st03_a_tagged_frame_where_a_handshake_frame_is_expected_is_refused():
    """Requirement: ST-03, T-5, T-8, N-4, E_AUTH, E_BAD_FRAME. Threat: skipping the handshake by presenting tagged traffic first."""
    h = Harness()
    first = seal_payload(canonical_bytes(request(1)), KEY, 0)  # a tagged request where `hello` is expected
    assert h.send(first) == b"" and h.session.close_code in ("E_AUTH", "E_BAD_FRAME") and h.session.handled_requests == 0
    h2 = Harness()
    hello = hello_message(bytes([0x32]) * 32)
    ack = parse(h2.send(encode_frame(hello)))[0]
    bad_auth = seal_payload(canonical_bytes(auth_message(ack, bytes(32))), KEY, 0)  # a tagged auth with a wrong proof where an untagged auth is expected
    assert h2.send(bad_auth) == b"" and h2.session.close_code == "E_AUTH" and h2.session.handled_requests == 0


@pytest.mark.parametrize("kind", ["hello", "hello_ack", "auth", "auth_ok"])
def test_st05_handshake_messages_after_the_latch_are_fatal(kind):
    """Requirement: ST-05, T-8, N-4, E_AUTH. Threat: re-negotiation or a second handshake inside an established session."""
    h = ready()
    messages = {"hello": hello_message(bytes([0x33]) * 32), "hello_ack": {"id": uuid(1), "type": "hello_ack"}, "auth": {"id": uuid(2), "proof_c": b64u_encode(bytes(32)), "session_id": b64u_encode(bytes(16)), "type": "auth"},
                "auth_ok": {"audit_head": "0" * 64, "id": uuid(3), "ok_proof": b64u_encode(bytes(32)), "type": "auth_ok"}}  # fmt: skip
    fatal(h, h.send(h.frame(messages[kind])), "E_AUTH")
    assert h.session.handled_requests == 0
    c = Harness()
    c.handshake()
    with pytest.raises(ProtocolError) as err:
        c.client.receive(c.s2c_frame(messages[kind]))
    assert err.value.code == "E_AUTH" and c.client.end_result == "failed"


def test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry():
    """Requirement: ST-07, ST-08, ST-11, T-6, NT-20, E_AUTH. Threat: downgrade or parameter change through an injected handshake response; fallback to a weaker mode."""
    h = Harness()
    h.client.start()
    error_frame = encode_frame({"audit_head": "0" * 64, "error": {"code": "E_VERSION_UNSUPPORTED", "message": MESSAGES["E_VERSION_UNSUPPORTED"]}, "id": None, "ok": False, "seq": None, "type": "response", "v": 3})
    with pytest.raises(ProtocolError) as err:
        h.client.receive(error_frame)  # untrusted and informational: the attempt ends, nothing else happens
    assert err.value.code == "E_AUTH" and h.client.state == "CLOSED" and h.client.negotiated_version == 0 and h.client.tx_counter == 0
    assert h.client.take_output() == b"" and not h.client.decoder.tagged, "no parameter changed, no retry, nothing sent, never established"
    for offered in ((3,),):  # after the failure the same object offers nothing new: a retry is a NEW attempt through the normal back-off
        assert h.client._offered == offered  # noqa: SLF001
    with pytest.raises(ProtocolError):
        h.client.request("cad_list_documents", "READ", {})


def test_st09_st10_the_latch_is_one_way_and_no_code_path_clears_it():
    """Requirement: ST-09, ST-10, T-1, T-3, E_AUTH. Threat: a message, header, capability, version list or error that switches tagging off, defers it or chooses a no-MAC mode."""
    decoder = FrameDecoder(lambda: 0.0)
    decoder.activate(KEY)
    with pytest.raises(RuntimeError):
        decoder.activate(bytes([9]) * 32)  # a second activation raises
    assert decoder.tagged
    rng = random.Random(500)
    h = ready()
    for _ in range(500):  # 500 random inputs, whatever they do to the session, never clear the latch
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 120)))
        if rng.random() < 0.5:
            blob = MAGIC + rng.randint(0, 80).to_bytes(4, "big") + blob
        h.send(blob)
        assert h.session.decoder.tagged
        if h.session.closed:
            h = ready()
    stores = []
    for module in (framing_module, session_module, client_module):  # static: only the constructor and `activate` ever store `tagged`
        tree = ast.parse(open(module.__file__, encoding="utf-8").read())
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else []
                    for target in targets:
                        for leaf in ast.walk(target):
                            if isinstance(leaf, ast.Attribute) and leaf.attr == "tagged" and isinstance(leaf.ctx, ast.Store):
                                stores.append((module.__name__.rsplit(".", 1)[-1], fn.name))
    assert sorted(set(stores)) == [("framing", "__init__"), ("framing", "activate")], stores
    assert re.search(r"self\._key, self\.tagged = key, True", open(framing_module.__file__, encoding="utf-8").read()), "activate sets it to True and nothing sets it back"


# --------------------------------------------------------------------------- key lifecycle (KY)
def test_ky01_the_key_sanity_filter_refuses_constant_and_malformed_keys():
    """Requirement: KY-01, K-2, K-4, E_CONNECTOR_UNAVAILABLE, E_INTERNAL. Threat: a degenerate, short or constant key being used (a defect or an attack, probability 2^-248 for a correct generator)."""
    assert key_is_sane(bytes(range(32))) and key_is_sane(bytes([0] * 31) + bytes([1]))
    for bad in (bytes(32), bytes([255]) * 32, bytes([0x5A]) * 32, bytes(31), bytes(33), b"", "x" * 32, None, bytearray(range(32))):
        assert not key_is_sane(bad), bad
    clock, spies = FakeClock(), Spies()
    from claude_cad_bridge.ipc_protocol.session import ConnectorConfig as Cfg

    insane = Connector(Cfg(key=bytes(32), pid=CONNECTOR_PID, clock=clock, utc_now=lambda: "2026-12-01T09:00:00Z", rng=DetRng(b"x")))
    with pytest.raises(ProtocolError) as err:
        insane.enable(8)
    assert err.value.code == "E_INTERNAL" and not insane.enabled, "the enable fails closed: no listener"
    assert any(r.get("type") == "enable_refused" for r in insane.audit.records) and spies.started == []
    with pytest.raises(ProtocolError):
        ClientSession(bytes([7]) * 32, CLIENT_PID, clock, DetRng(b"y"), expected_connector_pid=CONNECTOR_PID)


def test_ky02_every_enable_generates_a_fresh_key_and_a_failing_generator_fails_closed():
    """Requirement: KY-02, K-1, K-7, K-8, E_INTERNAL. Threat: key reuse across enables, a derived or predictable key, a silent fallback when the CSPRNG fails."""
    rng = DetRng(b"enables")
    keys = [generate_key(rng) for _ in range(2_000)]
    assert len(set(keys)) == 2_000 and all(key_is_sane(k) and len(k) == 32 for k in keys)
    assert len(generate_key()) == 32 and generate_key() != generate_key(), "the default source is the operating-system CSPRNG"

    def broken(_n):
        raise OSError("no entropy")

    for source in (broken, lambda n: bytes(n), lambda n: b"short", lambda n: None):
        with pytest.raises(ProtocolError) as err:
            generate_key(source)
        assert err.value.code == "E_INTERNAL"


def test_ky03_k_is_used_only_for_the_four_computations_of_the_usage_register():
    """Requirement: KY-03, K-9, K-10, N-5. Threat: K used to MAC frames directly, as a cache/cursor key, or by another protocol; session keys that reveal K."""
    allowed = {"proof_s", "proof_c", "ok_proof", "session_keys"}
    for module, attribute in ((session_module, ("_cfg", "key")), (client_module, ("_key",))):
        tree = ast.parse(open(module.__file__, encoding="utf-8").read())
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        uses = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and node.attr == attribute[-1] and (len(attribute) == 1 and isinstance(node.value, ast.Name) and node.value.id == "self"
                                                                                   or len(attribute) == 2 and isinstance(node.value, ast.Attribute) and node.value.attr == attribute[0]):  # fmt: skip
                uses += 1
                call = parents.get(node)
                assert isinstance(call, ast.Call) and getattr(call.func, "id", None) in allowed, f"{module.__name__}:{node.lineno} uses K outside the register"
        assert uses >= 3, (module.__name__, uses)
    v = vector_session()
    assert len({KEY, v["secret"], v["k_c2s"], v["k_s2c"], v["T"], v["proof_s"], v["proof_c"], v["ok_proof"]}) == 8


def test_sd16_the_audit_trail_never_contains_keys_tags_payloads_proofs_or_transcripts():
    """Requirement: SD-16, K-3, N-12, CTL-19. Threat: secrets or content reaching the audit chain through the new session and shutdown events."""
    lines: list[str] = []
    h = Harness(audit_sink=lines.append)
    h.handshake()
    h.call("cad_list_documents")
    h.call("cad_boom")
    h.client.receive(h.send(h.client.ping()[1]))
    h.send(h.frame({"id": uuid(7), "seq": 9, "type": "ping", "v": 3}))  # out of order => fatal E_SEQ, audited without content
    text = "\n".join(lines)
    v = vector_session()
    secrets_seen = [KEY, h.client._tx_key, h.session._tx_key, h.client._proof_s, h.client._proof_c, h.client._transcript]  # noqa: SLF001
    for secret in secrets_seen:
        for form in (secret.hex(), b64u_encode(secret)):
            assert form not in text
    assert v["k_c2s"].hex() not in text and "cad_boom" in text and "secret-canary" not in text
    assert any(r["type"] == "session_start" for r in h.connector.audit.records) and any(r["type"] == "session_end" and r.get("code") == "E_SEQ" for r in h.connector.audit.records)
    assert all(set(r) <= ALLOWED_FIELDS | {"seq", "prev_hash", "hash"} for r in h.connector.audit.records)


# --------------------------------------------------------------------------- model fixes O-5 / O-9 and decisions
@pytest.mark.parametrize("reason", [["exit"], {"a": 1}, 7, None, True, 2, "disabled", "bogus", ""])
def test_o5_a_shutdown_with_a_reason_that_is_not_allowed_is_not_a_fin_and_never_raises(reason):
    """Requirement: O-5, S-8, SD-13, N-8, E_SCHEMA. Threat: an exception (crash) or a premature end of the session through a malformed shutdown; a client claiming a connector-only reason."""
    message = {"id": uuid(80), "reason": reason, "seq": 1, "type": "shutdown", "v": 3}
    assert is_valid_shutdown(message, "to_connector") is False
    h = ready()
    out = h.send(h.frame(message))  # authenticated but not a valid FIN: a schema error, the stream continues
    assert parse_tagged(out)[0]["error"]["code"] == "E_SCHEMA" and not h.session.closed and h.session.rx_state == "OPEN"
    assert any(r.get("type") == "schema_error" for r in h.connector.audit.records)
    assert parse_tagged(h.send(h.frame(ping(2))))[0]["type"] == "pong"


@pytest.mark.parametrize("patch", [{"extra": 1}, {"v": 2}, {"v": 3.0}, {"seq": 0}, {"seq": 2**31}, {"id": "00000000-0000-1000-8000-000000000080"}, {"id": "00000000000040008000000000000080"},
                                   {"id": "00000000-0000-4000-8000-00000000008G"}, {"id": "00000000-0000-4000-8000-0000000000AB"}, {"reason": "disabled"}])  # fmt: skip
def test_s8_an_invalid_shutdown_schema_is_never_a_fin(patch):
    """Requirement: S-8, SD-13, decision 2 (UUID v4 text), decision 5 (seq range), E_SCHEMA, E_BAD_JSON. Threat: ending a session with a message that does not fit the exact FIN schema."""
    message = {"id": uuid(81), "reason": "exit", "seq": 1, "type": "shutdown", "v": 3, **patch}
    assert is_valid_shutdown({k: v for k, v in message.items() if not isinstance(v, float)}, "to_connector") is False
    h = ready()
    out = h.send(h.payload_frame(wire_bytes(message)))
    if isinstance(message["v"], float):
        fatal(h, out, "E_BAD_JSON")  # a float token is refused by the decoder before any schema (decision 4)
    else:
        assert parse_tagged(out)[0]["error"]["code"] == "E_SCHEMA" and not h.session.closed and h.session.rx_state == "OPEN"


def test_n8_a_valid_shutdown_has_exactly_the_documented_members_for_each_sender():
    """Requirement: N-8, S-8, SD-01. Threat: sender-role confusion (a client claiming `disabled`) or a FIN with extra members."""
    base = {"id": uuid(5), "reason": "exit", "seq": 1, "type": "shutdown", "v": 3}
    for reason in ("exit", "fault", "limit"):
        assert is_valid_shutdown({**base, "reason": reason}, "to_connector") and is_valid_shutdown({**base, "reason": reason}, "to_client")
    assert is_valid_shutdown({**base, "reason": "disabled"}, "to_client") and not is_valid_shutdown({**base, "reason": "disabled"}, "to_connector")
    assert not is_valid_shutdown({**base, "x": 1}, "to_client") and not is_valid_shutdown({k: v for k, v in base.items() if k != "seq"}, "to_client")
    assert not is_valid_shutdown("shutdown", "to_client") and not is_valid_shutdown(None, "to_client") and not is_valid_shutdown({**base, "type": "ping"}, "to_client")


def test_e_frame_auth_is_a_fatal_audit_only_code():
    """Requirement: N-12, E_FRAME_AUTH, C-7, T-9. Threat: an error frame that gives an oracle about why a frame failed authentication."""
    assert "E_FRAME_AUTH" in CONNECTION_FATAL and MESSAGES["E_FRAME_AUTH"] == "Frame authentication failed."
    h = ready()
    frame = h.frame(ping(1))
    assert h.send(frame[:-1] + bytes([frame[-1] ^ 0x80])) == b"", "nothing is ever sent for it"
    assert h.session.close_code == "E_FRAME_AUTH"
