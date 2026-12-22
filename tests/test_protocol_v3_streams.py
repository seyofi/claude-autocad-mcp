"""G1A.2 tests for CCB-IPC/3, part 2: the `shutdown` half-close machine (SD, including the EXHAUSTIVE interleavings SD-X1 ... X4), chunked reads, partial
writes, allocation bound and parser state (IO), the attack tables (MT) and agreement of two receivers with the sealed IP-01 reference (IP-P1).

"Requirement:" / "Threat:" lines are parsed by tests/test_protocol_traceability.py. Everything runs against the in-memory fake peer.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import tracemalloc
from pathlib import Path

import pytest
from protocol_rx_reference import chunked, rx_production, rx_reference
from protocol_support import KEY, PEER, Harness, parse_tagged, ping, raw_handshake, request, uuid, vector_session

from claude_cad_bridge.ipc_protocol import framing as framing_module
from claude_cad_bridge.ipc_protocol.canonical import canonical_bytes
from claude_cad_bridge.ipc_protocol.errors import ProtocolError
from claude_cad_bridge.ipc_protocol.framing import MAGIC, FrameDecoder, frame_tag, seal_payload

REPO = Path(__file__).resolve().parents[1]


def fatal(h: Harness, out: bytes, code: str) -> None:
    assert out == b"" and h.session.closed and h.session.close_code == code and h.session.end_result == "failed", (out, h.session.close_code, h.session.end_cause)


def established(**overrides) -> Harness:
    h = Harness(**overrides)
    h.handshake()
    return h


def audit_types(h: Harness) -> list[str]:
    return [r["type"] for r in h.connector.audit.records]


# --------------------------------------------------------------------------- shutdown: who ends, in which order (SD-01 ... SD-03)
def test_sd01_a_client_initiated_shutdown_ends_both_directions_gracefully():
    """Requirement: SD-01, S-1, S-2, N-10.4, E_SHUTDOWN. Threat: a session that can only be ended by killing the transport (undetectable truncation)."""
    h = established()
    fin = h.client.shutdown("exit")
    assert parse_tagged(fin)[0] == {"id": parse_tagged(fin)[0]["id"], "reason": "exit", "seq": 1, "type": "shutdown", "v": 3}
    assert h.client.tx_state == "FIN_SENT" and h.client.phase == "ESTABLISHED" and not h.client.closed, "half-closed: it still waits for the connector's FIN"
    back = h.session.receive(fin)  # the connector answers with its own FIN as soon as its obligations are met
    assert parse_tagged(back)[0]["type"] == "shutdown" and h.session.phase == "TERMINATED" and h.session.end_result == "graceful"
    out, events = h.client.receive(back)
    assert out == b"" and ("shutdown", "exit") in events and h.client.phase == "TERMINATED" and h.client.end_result == "graceful"
    assert h.session.close_code is None and h.client.close_code is None
    assert {"shutdown_received", "shutdown_sent", "session_end"} <= set(audit_types(h))
    end = [r for r in h.connector.audit.records if r["type"] == "session_end"][0]
    assert end["result"] == "graceful" and end["rx_counter"] == 1 and end["tx_counter"] == 1


def test_sd02_a_connector_initiated_shutdown_ends_both_directions_gracefully():
    """Requirement: SD-02, S-1, S-2, N-10.4, E_SHUTDOWN. Threat: the kill switch (disable) leaving the client waiting or guessing."""
    h = established()
    notice = h.connector.disable("disabled")
    assert h.session.tx_state == "FIN_SENT" and not h.session.closed and not h.connector.enabled
    reply, events = h.client.receive(notice)
    assert ("shutdown", "disabled") in events and h.client.tx_state == "FIN_SENT" and h.client.rx_state == "FIN_RECEIVED"
    assert h.session.receive(reply) == b"" and h.session.end_result == "graceful" and h.client.end_result == "graceful"


def test_sd03_simultaneous_shutdown_has_no_tie_break_and_no_role_asymmetry():
    """Requirement: SD-03, S-1, S-5. Threat: two FINs crossing in flight being misread as a violation."""
    h = established()
    client_fin = h.client.shutdown("exit")
    server_fin = h.connector.disable("exit" if False else "disabled")
    assert h.session.receive(client_fin) == b"" and h.session.end_result == "graceful"  # our FIN was already sent: nothing more to say
    out, _ = h.client.receive(server_fin)
    assert out == b"" and h.client.end_result == "graceful" and h.client.tx_counter == 1 and h.session.tx_counter == 1


def test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying():
    """Requirement: SD-04, SD-05, SD-05b, SD-06, S-3, S-4, E_SEQ. Threat: smuggling traffic behind the end of a direction; replying before the stream is judged."""
    h = established(auto_reply=False)  # hold the half-closed state: the connector still owes its FIN
    fin = h.client.shutdown("exit")
    assert h.session.receive(fin) == b"" and h.session.rx_state == "FIN_RECEIVED" and h.session.tx_state == "OPEN" and not h.session.closed
    extra = h.frame({"id": uuid(70), "seq": 99, "type": "ping", "v": 3})
    fatal(h, h.session.receive(extra), "E_SEQ")  # SD-04: any frame after the FIN - and no MAC is computed for it
    assert h.session.decoder.mac_computations == 1 and h.session.end_cause == "bytes_after_fin"
    dup = established()
    first = dup.client.shutdown("exit")
    again = dup.frame({"id": uuid(71), "reason": "exit", "seq": 2, "type": "shutdown", "v": 3})
    fatal(dup, dup.send(first + again), "E_SEQ")  # SD-05: a duplicate FIN in the same read is judged BEFORE the connector replies or terminates
    tail = established()
    fin2 = tail.client.shutdown("exit")
    assert tail.send(fin2[:-1]) == b""
    fatal(tail, tail.send(fin2[-1:] + b"\x00"), "E_SEQ")  # SD-06: a stray byte in the same chunk as the FIN's last byte
    done = established()
    fin3 = done.client.shutdown("exit")
    done.client.receive(done.send(fin3))
    assert done.session.phase == "TERMINATED" and done.send(b"late bytes") == b""
    assert done.session.end_result == "graceful" and "bytes_after_end" in audit_types(done), "SD-05b: after TERMINATED bytes are not examined, but audited"


def test_sd04b_a_half_closed_connector_still_answers_its_request_in_flight_and_then_finishes():
    """Requirement: SD-04b, SD-07, S-2, O-1, O-2, E_CANCELLED. Threat: a request left unanswered (or a stuck grace period) because the client announced its end."""
    h = established(auto_reply=False)
    rid, frame = h.client.request("cad_slow_read", "READ", {"steps": 99})
    assert h.send(frame) == b"" and h.session.handled_requests == 1
    fin = h.client.shutdown("exit")
    answer = h.session.receive(fin)  # O-2: the in-flight request is cancelled and ANSWERED, in the connector's own direction
    assert [m["type"] for m in parse_tagged(answer)] == ["response"] and parse_tagged(answer)[0]["error"]["code"] == "E_CANCELLED"
    assert h.session.rx_state == "FIN_RECEIVED" and h.session.tx_state == "OPEN" and h.spies.aborted == 1
    out, events = h.client.receive(answer)
    assert h.client.outcomes[rid] == "ANSWERED_ERROR:E_CANCELLED" and events[0][:3] == ("response", rid, False)
    last = h.session.shutdown("exit")  # the application now sends the FIN it owed
    h.client.receive(last)
    assert h.session.end_result == h.client.end_result == "graceful"


def test_sd08_a_local_shutdown_answers_the_request_in_flight_before_the_fin():
    """Requirement: SD-08, O-1, N-10.3, E_SHUTDOWN. Threat: a request that the connector admitted and then never answered."""
    h = established()
    rid, frame = h.client.request("cad_slow_read", "READ", {"steps": 99})
    h.send(frame)
    notice = h.connector.disable("disabled")
    frames = parse_tagged(notice)
    assert [m["type"] for m in frames] == ["response", "shutdown"] and frames[0]["error"]["code"] == "E_SHUTDOWN" and h.spies.aborted == 1
    reply, events = h.client.receive(notice)
    assert h.client.outcomes[rid] == "ANSWERED_ERROR:E_SHUTDOWN" and h.client.unanswered == 0
    assert h.session.receive(reply) == b"" and h.session.end_result == "graceful"


def test_sd09_a_request_that_crosses_the_connectors_shutdown_is_never_executed():
    """Requirement: SD-09, O-3, O-4, N-11, S-9. Threat: executing a request after the connector announced its end (outcome-unknown for the client)."""
    h = established()
    notice = h.connector.disable("disabled")  # the connector's FIN is on its way ...
    rid, frame = h.client.request("cad_list_documents", "READ", {})  # ... while the client, who has not seen it yet, sends a request
    assert h.send(frame) == b"" and h.session.handled_requests == 0 and h.spies.started == [], "discarded, never executed, no reply possible"
    assert "request_discarded" in audit_types(h)
    reply, events = h.client.receive(notice)
    assert h.client.outcomes[rid] == "ABORTED_SESSION_ENDED" and h.client.unanswered == 1
    shown = [r for r in h.client.audit if r["type"] == "shutdown_received"][0]
    assert shown["unanswered"] == 1
    assert h.session.receive(reply) == b"" and h.session.end_result == "graceful"
    end = [r for r in h.client.audit if r["type"] == "session_end"][0]
    assert end["result"] == "graceful" and end["unanswered"] == 1


def test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end():
    """Requirement: SD-10, SD-10a, SD-10b, SD-10c, SD-10d, SD-10e, S-12, N-10.3. Threat: truncation (EOF, stall, crash) being indistinguishable from a graceful end."""
    a = established()  # (a) EOF without any FIN
    a.session.disconnect()
    assert a.session.end_cause == "eof_before_fin" and a.session.end_result == "failed" and a.session.close_code is None
    rec = [r for r in a.connector.audit.records if r["type"] == "abrupt_end"][0]
    assert rec["cause"] == "eof_before_fin" and set(rec) <= {"type", "ts_utc", "session_id", "cause", "rx_counter", "tx_counter", "seq", "prev_hash", "hash"}
    b = established()  # (b) EOF in the middle of a frame
    b.send(b.frame(ping(1))[:20])
    b.session.disconnect()
    assert b.session.end_cause == "eof_mid_frame"
    c = established()  # (c) EOF after both FINs is clean: nothing more is recorded
    c.client.receive(c.send(c.client.shutdown("exit")))
    count = len(c.connector.audit.records)
    c.session.disconnect()
    assert c.session.end_result == "graceful" and len(c.connector.audit.records) == count
    d = established(auto_reply=False)  # (d) after the peer's FIN but before ours
    d.send(d.client.shutdown("exit"))
    d.session.disconnect()
    assert d.session.end_cause == "eof_before_local_fin"
    e = established(auto_reply=False, grace_s=5.0)  # (e) our FIN is never sent: the grace timer ends it - at 5.0 s, not at 4.9 s (SD-11)
    e.send(e.client.shutdown("exit"))
    e.clock.advance(4.9)
    assert e.session.tick() == b"" and not e.session.closed
    e.clock.advance(0.1)
    assert e.session.tick() == b"" and e.session.closed and e.session.end_cause == "grace_expired" and e.session.end_result == "failed"
    f = established(client={"auto_reply": False})  # the client's side of the same rule: the connector's FIN arrived, the client never answered
    f.client.receive(f.connector.disable("disabled"))
    f.clock.advance(5.0)
    f.client.tick()
    assert f.client.end_cause == "grace_expired" and f.client.end_result == "failed"


def test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter():
    """Requirement: SD-11, SD-12, S-9, W-2, C-3, IO-04, IO-05. Threat: a frame after the end of a direction; counter reuse after a short or failed write (tag-nonce reuse)."""
    h = established()
    h.client.shutdown("exit")
    for call in (lambda: h.client.ping(), lambda: h.client.request("cad_list_documents", "READ", {}), lambda: h.client.cancel(uuid(1))):
        with pytest.raises(ProtocolError):
            call()
    assert h.client.tx_counter == 1 and h.client.shutdown("exit") == b"", "refused locally, no bytes, no counter consumed"
    g = established()
    assert g.session.shutdown("exit") != b"" and g.session.shutdown("exit") == b"" and g.session.tx_counter == 1
    w = established()
    rid, frame = w.client.request("cad_list_documents", "READ", {})
    assert w.client.tx_counter == 1
    w.client.write_failed()  # the write failed after the frame was produced: the counter stays consumed
    assert w.client.tx_counter == 1 and w.client.end_cause == "transport_error" and w.client.end_result == "failed"
    assert w.client.outcomes[rid] == "ABORTED_SESSION_FAILED"
    with pytest.raises(ProtocolError):
        w.client.request("cad_list_documents", "READ", {})
    assert w.client.tx_counter == 1


def test_sd14_sd15_outcomes_are_set_once_and_never_change():
    """Requirement: SD-14, SD-15, N-11, E_FRAME_AUTH. Threat: an answered request being re-labelled by a later failure, or an unknown outcome being reported as success."""
    h = established()
    done = h.call("cad_list_documents")[0]
    pending, frame = h.client.request("cad_slow_read", "READ", {"steps": 99})
    h.send(frame)
    assert h.client.outcomes[done] == "ANSWERED_OK" and h.client.outcomes[pending] is None
    with pytest.raises(ProtocolError):
        h.client.receive(b"CCB3" + (10).to_bytes(4, "big") + bytes(10) + bytes(32))  # a forged frame: FAILED
    assert h.client.outcomes[done] == "ANSWERED_OK", "answered, then the session fails: it stays answered"
    assert h.client.outcomes[pending] == "ABORTED_SESSION_FAILED" and h.client.unanswered == 1
    assert h.client.end_result == "failed" and h.client.close_code == "E_FRAME_AUTH"
    assert any(r["type"] == "frame_auth_failure" and r["counter"] == h.client.rx_counter for r in h.client.audit)


def test_s16_the_connector_takes_a_shutdown_as_a_fin_only_with_the_next_seq_and_a_new_id():
    """Requirement: S-16, SD-13, N-7, N-8, E_SEQ, E_REPLAY. Threat: an out-of-order or replayed shutdown ending a session; the session machine and the stream receiver being read as one thing."""
    wrong = established()
    fatal(wrong, wrong.send(wrong.frame({"id": uuid(95), "reason": "exit", "seq": 5, "type": "shutdown", "v": 3})), "E_SEQ")
    again = established()
    assert parse_tagged(again.send(again.frame({"id": uuid(96), "seq": 1, "type": "ping", "v": 3})))[0]["type"] == "pong"
    reply = parse_tagged(again.send(again.frame({"id": uuid(96), "reason": "exit", "seq": 2, "type": "shutdown", "v": 3})))  # the id was already used
    assert reply[0]["error"]["code"] == "E_REPLAY" and again.session.rx_state == "OPEN" and again.session.tx_state == "OPEN" and not again.session.closed, "not a FIN"
    assert parse_tagged(again.send(again.frame({"id": uuid(97), "seq": 3, "type": "ping", "v": 3})))[0]["type"] == "pong", "the session goes on"
    # the stream receiver RX judges neither seq nor replay: the very same out-of-order shutdown is a GRACEFUL end of a stream
    payload = canonical_bytes({"id": uuid(95), "reason": "exit", "seq": 5, "type": "shutdown", "v": 3})
    key = vector_session()["k_c2s"]
    expected = ([hashlib.sha256(payload).hexdigest()], ("GRACEFUL", None))
    assert rx_reference(key, seal_payload(payload, key, 0), "client") == expected and rx_production(key, [seal_payload(payload, key, 0)], "client") == expected
    client_side = established()  # the client does not track the connector's seq (unchanged since CCB-IPC/2): a connector FIN is judged by its schema
    _, events = client_side.client.receive(client_side.s2c_frame({"id": uuid(98), "reason": "exit", "seq": 77, "type": "shutdown", "v": 3}))
    assert ("shutdown", "exit") in events and client_side.client.rx_state == "FIN_RECEIVED"


# --------------------------------------------------------------------------- exhaustive interleavings (SD-X1 ... SD-X4)
class World:
    """Two REAL endpoints joined by two FIFO byte queues; every step is one deterministic action. Used to explore ALL orderings."""

    def __init__(self, scenario: dict):
        self.h = Harness()
        self.h.handshake()
        self.c2s: list[bytes] = []
        self.s2c: list[bytes] = []
        # a script is a list of GROUPS; the steps of one group may happen in any order, the groups happen in sequence
        self.client_script = [sorted(g) if isinstance(g, (set, frozenset, list, tuple)) else [g] for g in scenario["client"]]
        self.server_script = [sorted(g) if isinstance(g, (set, frozenset, list, tuple)) else [g] for g in scenario["server"]]
        self.rid: str | None = None
        self.violations: list[str] = []
        if scenario.get("preload") == "in_flight":
            self.rid, frame = self.h.client.request("cad_list_documents", "READ", {})
            self.h.session.receive(frame)  # admitted, not yet answered
            assert self.h.session._pending is not None  # noqa: SLF001

    def actions(self) -> list[tuple]:
        out = []
        if self.client_script:
            out.extend(("C", step) for step in self.client_script[0])
        if self.server_script:
            out.extend(("S", step) for step in self.server_script[0])
        if self.c2s:
            out.append(("dc",))
        if self.s2c:
            out.append(("ds",))
        return out

    def apply(self, action: tuple) -> None:
        h, client, session = self.h, self.h.client, self.h.session
        if action[0] == "C":
            step = action[1]
            self.client_script[0].remove(step)
            if not self.client_script[0]:
                self.client_script.pop(0)
            if step == "request" and client.state == "READY" and client.tx_state == "OPEN":
                self.rid, frame = client.request("cad_list_documents", "READ", {})
                self.c2s.append(frame)
            elif step == "ping" and client.state == "READY" and client.tx_state == "OPEN":
                self.c2s.append(client.ping()[1])
            elif step == "shutdown":
                frame = client.shutdown("exit")
                if frame:
                    self.c2s.append(frame)
        elif action[0] == "S":
            step = action[1]
            self.server_script[0].remove(step)
            if not self.server_script[0]:
                self.server_script.pop(0)
            if step == "pump":
                out = session.pump()
            else:
                out = session.shutdown("exit")
            if out:
                self.s2c.append(out)
        elif action[0] == "dc":
            frame = self.c2s.pop(0)
            before, tx = session.handled_requests, session.tx_state
            out = session.receive(frame)
            if session.handled_requests > before and (tx != "OPEN" or session.closed):
                self.violations.append("a request was executed after the connector's FIN")
            if out:
                self.s2c.append(out)
        else:
            frame = self.s2c.pop(0)
            out, _events = client.receive(frame)
            if out:
                self.c2s.append(out)

    def signature(self) -> tuple:
        c, s = self.h.client, self.h.session
        return (c.state, c.tx_state, c.rx_state, c.tx_counter, c.rx_counter, tuple(sorted(c.outcomes.items(), key=str)), s.state, s.tx_state, s.rx_state, s.tx_counter,
                s.rx_counter, s.handled_requests, s._pending is not None, tuple(map(tuple, self.client_script)), tuple(map(tuple, self.server_script)), tuple(self.c2s), tuple(self.s2c))  # noqa: SLF001


def replay(scenario: dict, path: tuple) -> World:
    world = World(scenario)
    for action in path:
        world.apply(action)
    return world


def explore(scenario: dict) -> tuple[int, int, set]:
    """Breadth-first over all distinct states; returns (states, terminal states, client outcomes seen). Asserts every invariant on the way."""
    seen = {replay(scenario, ()).signature()}
    frontier = [()]
    terminal, outcomes, states = 0, set(), 1
    while frontier:
        nxt = []
        for path in frontier:
            world = replay(scenario, path)
            enabled = world.actions()
            assert not world.violations, (path, world.violations)
            if not enabled:
                terminal += 1
                h = world.h
                assert h.client.phase == "TERMINATED" and h.session.phase == "TERMINATED", (path, h.client.state, h.session.state, h.client.end_cause, h.session.end_cause)
                assert h.client.end_result == h.session.end_result == "graceful" and not world.c2s and not world.s2c
                assert not any(r["type"] == "session_end" and r["result"] == "failed" for r in h.connector.audit.records + h.client.audit)
                assert h.session.close_code is None and h.client.close_code is None
                executed = h.session.handled_requests
                for rid, outcome in h.client.outcomes.items():
                    outcomes.add(outcome)
                    assert outcome in ("ANSWERED_OK", "ANSWERED_ERROR:E_CANCELLED", "ANSWERED_ERROR:E_SHUTDOWN", "ABORTED_SESSION_ENDED"), (path, outcome)
                    assert outcome.startswith("ANSWERED") == (executed >= 1), (path, outcome, executed)  # answered iff the connector executed it
                continue
            for action in enabled:
                child = (*path, action)
                fresh = replay(scenario, child)
                assert not fresh.violations, (child, fresh.violations)
                key = fresh.signature()
                if key not in seen:
                    seen.add(key)
                    states += 1
                    nxt.append(child)
        frontier = nxt
    return states, terminal, outcomes


@pytest.mark.parametrize(("name", "scenario", "expected_outcomes"), [
    ("SD-X1 idle", {"client": ["ping", "shutdown"], "server": ["shutdown"]}, set()),
    ("SD-X1b idle, free order", {"client": [("ping", "shutdown")], "server": [("shutdown",)]}, set()),
    ("SD-X2 request in transit", {"client": ["request", "shutdown"], "server": ["shutdown"]},
     {"ANSWERED_ERROR:E_CANCELLED", "ANSWERED_ERROR:E_SHUTDOWN", "ABORTED_SESSION_ENDED"}),
    ("SD-X3 request in flight", {"client": ["shutdown"], "server": [("pump", "shutdown")], "preload": "in_flight"},
     {"ANSWERED_OK", "ANSWERED_ERROR:E_CANCELLED", "ANSWERED_ERROR:E_SHUTDOWN"}),
    ("SD-X4 nothing sent", {"client": ["shutdown"], "server": ["shutdown"]}, set()),
    ("SD-X5 everything free", {"client": [("request", "ping", "shutdown")], "server": [("pump", "shutdown")]},
     {"ANSWERED_OK", "ANSWERED_ERROR:E_CANCELLED", "ANSWERED_ERROR:E_SHUTDOWN", "ABORTED_SESSION_ENDED"}),
])  # fmt: skip
def test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes(name, scenario, expected_outcomes):
    """Requirement: SD-X1, SD-X2, SD-X3, SD-X4, SD-X5, S-1, S-5, O-1, O-2, O-3, O-4. Threat: an ordering of concurrent shutdown, requests and answers that loses a request, executes one after a FIN, or hangs."""
    states, terminal, outcomes = explore(scenario)
    assert states >= 8 and terminal >= 1, (name, states, terminal)
    if "free" in name and "everything" in name:
        assert states >= 500 and outcomes == expected_outcomes, (states, outcomes)  # the reachable client outcomes are exactly these four - never an unexplained state
    assert outcomes <= expected_outcomes | {"ANSWERED_OK"}, (name, outcomes)
    if expected_outcomes:
        assert outcomes, name


# --------------------------------------------------------------------------- chunking, partial writes, allocation, parser state (IO)
def genuine_streams() -> tuple[bytes, bytes, list[str]]:
    """A complete genuine client stream (7 frames + FIN) under the vector key, and its payload digests."""
    v = vector_session()
    messages = [ping(1), request(2, n=2), ping(3), request(4, "cad_query_entities", n=4, doc="d-0001"), {"id": uuid(5), "seq": 5, "target": uuid(4), "type": "cancel", "v": 3},
                ping(6), request(7, "cad_get_document_summary", n=7), {"id": uuid(8), "reason": "exit", "seq": 8, "type": "shutdown", "v": 3}]  # fmt: skip
    payloads = [canonical_bytes(m) for m in messages]
    stream = b"".join(seal_payload(p, v["k_c2s"], i) for i, p in enumerate(payloads))
    return stream, v["k_c2s"], [hashlib.sha256(p).hexdigest() for p in payloads]


def test_io01_io03_the_verdict_never_depends_on_how_the_stream_was_chunked():
    """Requirement: IO-01, IO-03, N-7 (lazy decoding), N-8 (chunking invariance), F-1. Threat: parser-state or timing differences between a whole read and a byte-by-byte read."""
    stream, key, digests = genuine_streams()
    whole = rx_reference(key, stream, "client")
    assert whole == (digests, ("GRACEFUL", None))
    assert rx_production(key, [stream], "client") == whole
    for cut in range(1, len(stream)):  # every two-way split
        assert rx_production(key, [stream[:cut], stream[cut:]], "client") == whole, cut
    assert rx_production(key, [stream[i : i + 1] for i in range(len(stream))], "client") == whole, "byte by byte"
    rng = random.Random(12345)
    for _ in range(300):
        cuts = rng.sample(range(1, len(stream)), rng.randint(1, 40))
        assert rx_production(key, chunked(stream, cuts), "client") == whole
    broken = stream[:400] + bytes([stream[400] ^ 0x10]) + stream[401:]  # and for a stream that fails: the same single verdict for every cut
    expected = rx_reference(key, broken, "client")
    assert expected[1][0] == "E_FRAME_AUTH"
    for cut in range(1, len(broken), 3):
        assert rx_production(key, [broken[:cut], broken[cut:]], "client") == expected, cut
    assert rx_production(key, [broken[i : i + 1] for i in range(len(broken))], "client") == expected


def mutate_streams(stream: bytes, key: bytes, frames: list[tuple[int, int]]) -> list[tuple[str, bytes]]:
    """The attack table: every mutation is a different way for an in-path party to alter, reorder, replay, forge, drop or cut a genuine stream."""
    rng = random.Random(2026)
    out: list[tuple[str, bytes]] = []
    for i, (a, b) in enumerate(frames):
        n = int.from_bytes(stream[a + 4 : a + 8], "big")
        spots = {"magic0": a, "magic3": a + 3, "len0": a + 4, "len3": a + 7, "payload_first": a + 8, "payload_mid": a + 8 + n // 2, "payload_last": a + 7 + n, "tag_first": a + 8 + n,
                 "tag_last": b - 1}  # fmt: skip
        for label, pos in spots.items():
            for bit in (0, 7):
                out.append((f"flip {label} bit{bit} f{i}", stream[:pos] + bytes([stream[pos] ^ (1 << bit)]) + stream[pos + 1 :]))
        out.append((f"zero tag f{i}", stream[: b - 32] + bytes(32) + stream[b:]))
        out.append((f"strip tag f{i}", stream[: b - 32] + stream[b:]))
        out.append((f"truncate tag f{i}", stream[: b - 1] + stream[b:]))
        out.append((f"length+1 f{i}", stream[: a + 4] + (n + 1).to_bytes(4, "big") + stream[a + 8 :]))
        out.append((f"length-1 f{i}", stream[: a + 4] + (n - 1).to_bytes(4, "big") + stream[a + 8 :]))
        out.append((f"length 0 f{i}", stream[: a + 4] + bytes(4) + stream[a + 8 :]))
        out.append((f"length FFFFFFFF f{i}", stream[: a + 4] + b"\xff\xff\xff\xff" + stream[a + 8 :]))
        out.append((f"duplicate f{i}", stream[:b] + stream[a:b] + stream[b:]))
        out.append((f"drop f{i}", stream[:a] + stream[b:]))
        out.append((f"replay f{i} at the end", stream + stream[a:b]))
        out.append((f"truncate before f{i}", stream[:a]))
        out.append((f"truncate inside f{i}", stream[: a + (b - a) // 2]))
        if i + 1 < len(frames):
            c, d = frames[i + 1]
            out.append((f"swap f{i}/f{i + 1}", stream[:a] + stream[c:d] + stream[a:b] + stream[d:]))
        forged_payload = canonical_bytes(request(40 + i, n=40 + i))
        out.append((f"forge f{i} with a random tag", stream[:a] + MAGIC + len(forged_payload).to_bytes(4, "big") + forged_payload + bytes(rng.getrandbits(8) for _ in range(32)) + stream[b:]))
        out.append((f"forge f{i} with another counter's tag", stream[:a] + MAGIC + len(forged_payload).to_bytes(4, "big") + forged_payload + frame_tag(key, i + 1, forged_payload) + stream[b:]))
    out.append(("garbage after the FIN", stream + b"\x00"))
    out.append(("a whole genuine frame after the FIN", stream + seal_payload(canonical_bytes(ping(9)), key, 8)))
    return out


def frame_offsets(stream: bytes) -> list[tuple[int, int]]:
    out, pos = [], 0
    while pos < len(stream):
        end = pos + 8 + int.from_bytes(stream[pos + 4 : pos + 8], "big") + 32
        out.append((pos, end))
        pos = end
    return out


def genuine_connector_stream() -> tuple[bytes, bytes, list[str]]:
    """A complete genuine connector stream (the TV-06 connector messages: pongs, responses and the FIN) under the vector key, and its payload digests."""
    v = vector_session()
    cancelled = {"code": "E_CANCELLED", "message": "Request cancelled."}
    messages = [{"id": uuid(1), "seq": 1, "type": "pong", "v": 3},
                {"audit_head": "0" * 64, "id": uuid(2), "ok": True, "result": {"documents": [{"doc": "d-0001", "saved": True}]}, "seq": 2, "truncated": False, "type": "response", "v": 3},
                {"id": uuid(3), "seq": 3, "type": "pong", "v": 3}, {"audit_head": "1" * 64, "error": cancelled, "id": uuid(4), "ok": False, "seq": 4, "type": "response", "v": 3},
                {"id": uuid(6), "seq": 6, "type": "pong", "v": 3}, {"audit_head": "2" * 64, "error": cancelled, "id": uuid(7), "ok": False, "seq": 7, "type": "response", "v": 3},
                {"id": uuid(9), "reason": "exit", "seq": 1, "type": "shutdown", "v": 3}]  # fmt: skip
    payloads = [canonical_bytes(m) for m in messages]
    stream = b"".join(seal_payload(p, v["k_s2c"], i) for i, p in enumerate(payloads))
    return stream, v["k_s2c"], [hashlib.sha256(p).hexdigest() for p in payloads]


@pytest.mark.parametrize(("sender", "source", "minimum"), [("client", genuine_streams, 265), ("connector", genuine_connector_stream, 232)])
def test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully(sender, source, minimum):
    """Requirement: MT-D1, IO-01, IO-02, C-8, C-7, E_FRAME_AUTH, E_BAD_FRAME, E_FRAME_TOO_LARGE, E_BAD_JSON, E_SEQ. Threat: any alteration, reordering, replay, forgery, drop, duplication or truncation of an authenticated stream, in either direction, being accepted."""
    stream, key, digests = source()
    attacks = mutate_streams(stream, key, frame_offsets(stream))
    assert len(attacks) >= minimum
    verdicts: dict[str, int] = {}
    for name, data in attacks:
        accepted, (verdict, cause) = rx_reference(key, data, sender)
        assert verdict != "GRACEFUL", name
        assert accepted == digests[: len(accepted)], f"{name}: only genuine frames in their genuine places may be accepted"
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
        assert rx_production(key, [data], sender) == (accepted, (verdict, cause)), name  # the incremental decoder agrees with the straight-line receiver
        assert rx_production(key, [data[i : i + 1] for i in range(0, len(data))], sender) == (accepted, (verdict, cause)), f"{name} (byte-wise)"
    assert set(verdicts) <= {"E_FRAME_AUTH", "ABRUPT", "E_SEQ", "E_BAD_JSON", "E_FRAME_TOO_LARGE", "E_BAD_FRAME"} and verdicts["E_FRAME_AUTH"] > 100


def test_io02_mac_before_parse_the_parser_only_ever_sees_authenticated_payloads():
    """Requirement: IO-02, N-7 (step 4 before step 5), C-4, TR-5. Threat: attacker-controlled bytes reaching the JSON parser (or a second MAC computation per frame)."""
    stream, key, digests = genuine_streams()
    for name, data in mutate_streams(stream, key, frame_offsets(stream)):
        decoder = FrameDecoder(lambda: 0.0)
        decoder.activate(key)
        decoder.push(data)
        accepted = 0
        while True:
            frame = decoder.pull()
            if frame is None or (frame.error is not None and decoder.dead):
                break
            accepted += 1
            if frame.message is not None and frame.message.get("type") == "shutdown":
                break
        assert decoder.parse_calls == accepted, name  # (an authenticated payload that is malformed would add one: none exists in this table)
        assert decoder.mac_computations <= accepted + 1, name


def test_io04_io05_partial_writes_deliver_identical_bytes_and_a_write_failure_at_any_offset_ends_the_sender():
    """Requirement: IO-04, IO-05, W-2, C-3, S-12, E_BAD_FRAME. Threat: a short or failed write corrupting the stream, or a counter being reused after a failure."""
    h = established()
    rid, frame = h.client.request("cad_list_documents", "READ", {})
    assert len(frame) == 40 + 149 + 0 or len(frame) > 100
    for step in (1, 3, 7, 8, 39, 40, 100, len(frame)):  # a writer that has to continue a short write from the same byte
        g = established()
        _, frame_g = g.client.request("cad_list_documents", "READ", {})
        answer = b"".join(g.session.receive(frame_g[i : i + step]) for i in range(0, len(frame_g), step)) or g.session.pump()
        _, events = g.client.receive(answer)
        assert events[0][:3] == ("response", _rid(g), True) and g.session.handled_requests == 1, step
    for k in range(len(frame)):  # failure after exactly k bytes were written
        g = established()
        rid_g, frame_g = g.client.request("cad_list_documents", "READ", {})
        assert g.session.receive(frame_g[:k]) == b""
        g.client.write_failed()
        assert g.client.tx_counter == 1 and g.client.end_cause == "transport_error" and g.client.outcomes[rid_g] == "ABORTED_SESSION_FAILED"
        g.session.disconnect()
        assert g.session.handled_requests == 0 and g.spies.started == [] and g.session.end_result == "failed"
        assert g.session.end_cause == ("eof_mid_frame" if k else "eof_before_fin"), k
        assert g.session.rx_counter == 0, "a partial frame never advances the counter"


def _rid(h: Harness) -> str:
    return next(iter(h.client.outcomes))


def test_io06_the_allocation_bound_holds_for_refused_and_for_maximal_frames():
    """Requirement: IO-06, N-7 (allocation bound), F-3, FM-06, FM-07. Threat: memory exhaustion before authentication through a hostile length."""
    cap = 4096
    payload = canonical_bytes({"pad": "x" * (cap - len(canonical_bytes({"pad": ""})))})
    assert len(payload) == cap
    frame = seal_payload(payload, KEY, 0, cap)
    decoder = FrameDecoder(lambda: 0.0, max_payload=cap)
    decoder.activate(KEY)
    peak = 0
    for i in range(0, len(frame), 100):
        decoder.push(frame[i : i + 100])
        peak = max(peak, decoder.buffered)
        got = decoder.pull()
    assert got is not None and got.message is not None and peak <= 8 + cap + 32 and decoder.max_need == 8 + cap + 32
    refused = FrameDecoder(lambda: 0.0, max_payload=cap)
    refused.activate(KEY)
    junk = b"J" * 65_536
    tracemalloc.start()
    refused.push(MAGIC + (cap + 1).to_bytes(4, "big"))
    assert refused.pull().error.code == "E_FRAME_TOO_LARGE"
    for _ in range(128):  # 8 MiB of junk after the refusal
        refused.push(junk)
    _, top = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert refused.buffered == 0 and top < 256 * 1024, (refused.buffered, top)
    huge = FrameDecoder(lambda: 0.0)
    huge.activate(KEY)
    huge.push(MAGIC + b"\xff\xff\xff\xff")
    assert huge.pull().error.code == "E_FRAME_TOO_LARGE" and huge.max_need == 0 and huge.buffered == 0


def test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag():
    """Requirement: IO-07, IO-08, F-6, L-04, E_BAD_FRAME. Threat: a peer that sends everything but the last byte of the tag and then stalls (slow-loris on an established session)."""
    h = established()
    frame = h.frame(ping(1))
    h.send(frame[:-1])  # 31 of the 32 tag bytes
    h.clock.advance(4.9)
    assert h.session.tick() == b"" and not h.session.closed
    assert parse_tagged(h.send(frame[-1:]))[0]["type"] == "pong", "completed at 4.9 s: accepted"
    g = established()
    stalled = g.frame(ping(1))
    g.send(stalled[:-1])
    g.clock.advance(5.0)
    assert g.session.tick() == b"" and g.session.close_code == "E_BAD_FRAME" and g.session.end_result == "failed"
    t = established()  # one byte per second on an established session
    closed_at = None
    frame_t = t.frame(ping(1))
    for second in range(len(frame_t)):
        t.send(frame_t[second : second + 1])
        t.clock.advance(1.0)
        t.session.tick()
        if t.session.closed:
            closed_at = second + 1
            break
    assert closed_at is not None and closed_at <= 6 and t.session.close_code == "E_BAD_FRAME", closed_at
    late = established()  # bytes that arrive AFTER the deadline kill the frame as well: no dependence on when tick() happens to run
    late.send(frame[:10])
    late.clock.advance(5.5)
    assert late.send(frame[10:]) == b"" and late.session.close_code == "E_BAD_FRAME"


def test_io09_every_authenticator_comparison_is_constant_time_by_construction():
    """Requirement: IO-09, F-5, NT-25. Threat: a timing oracle on the frame tag or the proofs (the timing itself is NOT measured here - register item OE-2)."""
    import importlib

    body = Path(framing_module.__file__).read_text(encoding="utf-8")
    assert body.count("hmac.compare_digest(") == 1
    for module in ("framing", "session", "client", "handshake"):
        path = Path(importlib.import_module(f"claude_cad_bridge.ipc_protocol.{module}").__file__)  # the module as imported (so a mutated copy is judged, not the checkout)
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if re.search(r"\b(tag|expected|proof\w*|ok_proof|confirmation)\b", code) and re.search(r"(?<![=!<>])(==|!=)(?!=)", code) and "key !=" not in code and "set(info)" not in code:
                pytest.fail(f"{module}:{number} compares an authenticator with ==/!=: {line.strip()}")


def test_io10_parser_state_there_is_no_resynchronisation_and_no_residue():
    """Requirement: IO-10, F-7, C-7, E_BAD_FRAME. Threat: garbage between valid frames being skipped so that later frames are accepted out of context."""
    key = KEY
    frames = [seal_payload(canonical_bytes(ping(n)), key, n - 1) for n in (1, 2, 3)]
    for feed in ("whole", "bytes"):
        decoder = FrameDecoder(lambda: 0.0)
        decoder.activate(key)
        stream = frames[0] + frames[1] + b"GARBAGE" + frames[2]
        pieces = [stream] if feed == "whole" else [stream[i : i + 1] for i in range(len(stream))]
        got = []
        for piece in pieces:
            for frame in decoder.feed(piece):
                if not decoder.dead or frame.error is None or not got or got[-1] != frame.error.code:
                    got.append(frame.message if frame.error is None else frame.error.code)
        assert got == [ping(1), ping(2), "E_BAD_FRAME"], (feed, got)
        assert decoder.dead and decoder.buffered == 0
        again = decoder.feed(frames[2])  # a caller that keeps asking after the error: still dead, still the same error, nothing consumed
        assert again[0].error.code == "E_BAD_FRAME" and decoder.buffered == 0
    clean = FrameDecoder(lambda: 0.0)
    clean.activate(key)
    for n in (1, 2, 3):
        clean.push(frames[n - 1][:-5])
        assert clean.pull() is None
        clean.push(frames[n - 1][-5:])
        assert clean.pull().message == ping(n) and clean.buffered == 0, "no residue between consecutive frames"


# --------------------------------------------------------------------------- IP-P1: the production decoder agrees with the straight-line receiver and with the sealed IP-01 reference
IP01 = REPO / "docs" / "audit" / "pma_r2_evidence" / "ip01"


@pytest.mark.skipif(not (IP01 / "ip01_inputs.json").exists() or not (IP01 / "ip01_reference_results.json").exists(), reason="the sealed IP-01 evidence is not in this checkout")
def test_ip_p1_two_receivers_agree_with_the_sealed_ip01_reference_on_all_272_cases():
    """Requirement: IP-P1, IP-01, N-8, TV-09, C-8. Threat: the production model drifting from the sealed reference verdicts (272 cases: valid conversations, 223 attacks, framing/JSON/limit, shutdown-schema, after-FIN, reserved-counter, truncations)."""
    inputs = json.loads((IP01 / "ip01_inputs.json").read_text(encoding="utf-8"))["task_r"]["cases"]
    sealed = {r["id"]: r for r in json.loads((IP01 / "ip01_reference_results.json").read_text(encoding="utf-8"))["task_r"]}
    assert len(inputs) == 272 and set(sealed) == {c["id"] for c in inputs}
    verdicts: dict[str, int] = {}
    for case in inputs:
        key, data = bytes.fromhex(case["key_hex"]), bytes.fromhex(case["stream_hex"])
        want = (sealed[case["id"]]["accepted_payload_sha256"], (sealed[case["id"]]["verdict"], sealed[case["id"]]["cause"]))
        args = (case["sender"], case["cap"], case["last"])
        assert rx_reference(key, data, *args) == want, case["id"]
        assert rx_production(key, [data], *args) == want, case["id"]
        assert rx_production(key, [data[i : i + 1] for i in range(len(data))], *args) == want, f"{case['id']} byte-wise"
        verdicts[want[1][0]] = verdicts.get(want[1][0], 0) + 1
    assert verdicts == {"GRACEFUL": 7, "E_FRAME_AUTH": 184, "ABRUPT": 43, "E_SEQ": 25, "E_BAD_JSON": 7, "E_FRAME_TOO_LARGE": 3, "E_BAD_FRAME": 2, "E_LIMIT": 1}
