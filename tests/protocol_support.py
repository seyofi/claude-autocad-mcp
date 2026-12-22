"""Deterministic fake-peer harness for the G1A protocol tests: in-memory, no transport, no real IPC, no AutoCAD.

What this harness MODELS (and therefore cannot prove): operating-system pipe security, peer process identity, thread and
lock behaviour inside AutoCAD, real time. Time is a virtual clock; randomness is a counter-based deterministic generator.

CCB-IPC/3 (G1A.2): after the handshake every frame is TAGGED. ``Harness.frame(message)`` builds a tagged client-to-connector frame under the
session key and the next counter (taken from the real ``ClientSession`` when it drove the handshake, otherwise from the hand-rolled
handshake of ``raw_handshake``); ``Harness.s2c_frame(message)`` does the same for a connector-to-client frame. Before the latch both fall
back to the untagged handshake framing, so a test can use one call for either phase.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from claude_cad_bridge.ipc_protocol.canonical import b64u_encode, decode_message
from claude_cad_bridge.ipc_protocol.client import ClientSession
from claude_cad_bridge.ipc_protocol.errors import ProtocolError
from claude_cad_bridge.ipc_protocol.framing import HEADER_LEN, MAGIC, TAG_LEN, FrameDecoder, encode_frame, seal_payload
from claude_cad_bridge.ipc_protocol.handshake import ok_proof, proof_c, proof_s, session_keys, transcript_hash
from claude_cad_bridge.ipc_protocol.results import page_items
from claude_cad_bridge.ipc_protocol.session import Connector, ConnectorConfig, ConnectorSession, PeerInfo, TaskResult, ToolDef

KEY = bytes(range(32))
CONNECTOR_PID = 1717
CLIENT_PID = 4242
PEER = PeerInfo(CLIENT_PID, image="D:/project/.venv/Scripts/python.exe", cmdline="python.exe -I -m claude_cad_bridge.server")
UTC = "2026-12-01T09:00:00Z"
CANARY = "secret-canary-xyz"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class DetRng:
    """Counter-based deterministic byte generator (reproducible, no OS entropy)."""

    def __init__(self, seed: bytes) -> None:
        self._seed, self._counter = seed, 0

    def __call__(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hashlib.sha256(self._seed + self._counter.to_bytes(8, "big")).digest()
            self._counter += 1
        return out[:n]


class QueueRng:
    """Returns pre-set byte strings in order (used to reproduce the documented test vectors)."""

    def __init__(self, *chunks: bytes) -> None:
        self._chunks = list(chunks)

    def __call__(self, n: int) -> bytes:
        chunk = self._chunks.pop(0)
        assert len(chunk) == n, (len(chunk), n)
        return chunk


class Spies:
    def __init__(self) -> None:
        self.forbidden_started = 0
        self.aborted = 0
        self.started: list[str] = []


class ImmediateTask:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def step(self) -> TaskResult | None:
        return TaskResult(self._data)

    def abort(self) -> None:  # nothing to undo
        pass


class SlowTask:
    def __init__(self, clock: FakeClock, spies: Spies, steps: int, cost_s: float) -> None:
        self._clock, self._spies, self._left, self._cost = clock, spies, steps, cost_s

    def step(self) -> TaskResult | None:
        self._clock.advance(self._cost)
        self._left -= 1
        return TaskResult({"done": True}) if self._left <= 0 else None

    def abort(self) -> None:
        self._spies.aborted += 1


class FailingTask:
    def __init__(self, error: Exception) -> None:
        self._error = error

    def step(self) -> TaskResult | None:
        raise self._error

    def abort(self) -> None:
        pass


def default_tools(clock: FakeClock, spies: Spies) -> dict[str, ToolDef]:
    def track(name: str, task: Any) -> Any:
        spies.started.append(name)
        return task

    def forbidden(_args: dict[str, Any], _ctx: dict[str, Any]) -> Any:
        spies.forbidden_started += 1
        return ImmediateTask({})

    def page(args: dict[str, Any], ctx: dict[str, Any]) -> Any:
        items = [{"handle": f"{i:04X}", "kind": "LINE"} for i in range(int(args.get("count", 200)))]
        shown, truncated, cursor = page_items(items, int(args.get("budget", 600)), b"binding-1")
        return ImmediateTask({"items": shown})  # truncated/next are exercised through page_items directly

    return {
        "cad_list_documents": ToolDef("cad_list_documents", "READ", lambda a, c: track("cad_list_documents", ImmediateTask({"documents": [{"doc": "d-0001", "saved": True}]}))),
        "cad_slow_read": ToolDef("cad_slow_read", "READ", lambda a, c: track("cad_slow_read", SlowTask(clock, spies, int(a.get("steps", 3)), float(a.get("cost_ms", 100)) / 1000))),
        "cad_page_read": ToolDef("cad_page_read", "READ", lambda a, c: track("cad_page_read", page(a, c))),
        "cad_big_read": ToolDef("cad_big_read", "READ", lambda a, c: track("cad_big_read", ImmediateTask({"blob": "x" * 5000}))),
        "cad_boom": ToolDef("cad_boom", "READ", lambda a, c: track("cad_boom", FailingTask(RuntimeError(CANARY)))),
        "cad_latch": ToolDef("cad_latch", "READ", lambda a, c: track("cad_latch", FailingTask(ProtocolError("E_UNEXPECTED_MODIFICATION")))),
        "cad_nodoc": ToolDef("cad_nodoc", "READ", lambda a, c: track("cad_nodoc", FailingTask(ProtocolError("E_DOC_NOT_FOUND")))),
        "cad_docgone": ToolDef("cad_docgone", "READ", lambda a, c: track("cad_docgone", FailingTask(ProtocolError("E_DOC_CLOSED")))),
        "fake_propose_op": ToolDef("fake_propose_op", "PROPOSE", forbidden),  # table entries only: must never start (no PROPOSE/COMMIT exists)
        "fake_commit_op": ToolDef("fake_commit_op", "COMMIT", forbidden),
    }


def make_connector(clock: FakeClock, rng: Any, spies: Spies, **overrides: Any) -> Connector:
    tools = overrides.pop("tools", None) or default_tools(clock, spies)
    config = ConnectorConfig(key=KEY, pid=CONNECTOR_PID, clock=clock, utc_now=lambda: UTC, rng=rng, tools=tools, **overrides)
    connector = Connector(config)
    connector.enable(8)
    return connector


def parse(data: bytes, clock: Any = None) -> list[dict[str, Any]]:
    """Decode UNTAGGED (handshake) connector output into messages (asserts that the connector only ever emits well-formed frames)."""
    frames = FrameDecoder(clock or (lambda: 0.0), 4_194_304).feed(data)
    assert all(f.error is None for f in frames), [f.error for f in frames]
    return [f.message for f in frames if f.message is not None]


def parse_tagged(data: bytes) -> list[dict[str, Any]]:
    """Decode TAGGED output into messages WITHOUT verifying tags or counters (structure only; tests that care use a keyed FrameDecoder)."""
    out: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        assert data[pos : pos + 4] == MAGIC, data[pos : pos + 8]
        n = int.from_bytes(data[pos + 4 : pos + HEADER_LEN], "big")
        end = pos + HEADER_LEN + n + TAG_LEN
        assert end <= len(data), "incomplete tagged frame in connector output"
        out.append(decode_message(data[pos + HEADER_LEN : pos + HEADER_LEN + n]))
        pos = end
    return out


def raw_frame(payload: bytes) -> bytes:
    """An UNTAGGED frame around raw payload bytes (handshake-mode tests, deliberately malformed handshake payloads)."""
    return MAGIC + len(payload).to_bytes(4, "big") + payload


def wire_bytes(message: dict[str, Any]) -> bytes:
    """Compact JSON that, unlike the protocol encoder, will also serialise floats (so that tests can send what a hostile peer could send)."""
    return json.dumps(message, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def uuid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


class Harness:
    """Client <-> connector over an in-memory byte link, driven step by step by the test."""

    def __init__(self, **overrides: Any) -> None:
        self.clock = FakeClock()
        self.spies = Spies()
        seed = overrides.pop("seed", b"connector")
        client_args = overrides.pop("client", {})
        self.connector = make_connector(self.clock, DetRng(seed), self.spies, **overrides)
        self.session: ConnectorSession = self.connector.accept(PEER)
        self.client = ClientSession(KEY, CLIENT_PID, self.clock, DetRng(b"client"), expected_connector_pid=CONNECTOR_PID, **client_args)
        self.recorded: list[bytes] = []  # every byte string the client sent (for replay tests)
        self._raw_c2s: bytes | None = None  # hand-rolled handshake (raw_handshake): the client-to-connector key and its counter
        self._raw_counter = 0

    def send(self, data: bytes, chunk: int | None = None) -> bytes:
        """Deliver client bytes to the connector (optionally split into chunks); returns what the connector answered."""
        self.recorded.append(data)
        if chunk is None:
            return self.session.receive(data)
        return b"".join(self.session.receive(data[i : i + chunk]) for i in range(0, len(data), chunk))

    def handshake(self) -> None:
        ack = self.send(self.client.start())
        out, _ = self.client.receive(ack)
        ok = self.send(out)
        _, events = self.client.receive(ok)
        assert ("ready",) in events and self.session.state == "READY"

    def call(self, tool: str, klass: str = "READ", args: dict[str, Any] | None = None, deadline_ms: int = 10_000, pumps: int = 50) -> tuple[str, bool, dict[str, Any]]:
        rid, frame = self.client.request(tool, klass, args or {}, deadline_ms)
        answer = self.send(frame)
        for _ in range(pumps):
            if answer:
                break
            answer = self.session.pump()
        _, events = self.client.receive(answer)
        for event in events:
            if event[0] == "response" and event[1] == rid:
                return rid, event[2], event[3]
        raise AssertionError(f"no response for {tool}: {events}")

    # --- hand-crafted authenticated traffic: tagged under the real session key at the next counter of that direction
    def _c2s(self) -> tuple[bytes | None, int]:
        """(key, counter) of the next client-to-connector frame, consuming the counter. (None, 0) while no session key exists."""
        if self.client.state == "READY":
            counter = self.client.tx_counter
            self.client.tx_counter += 1
            return self.client._tx_key, counter  # noqa: SLF001 - the test models the client's own sender
        if self._raw_c2s is not None:
            counter, self._raw_counter = self._raw_counter, self._raw_counter + 1
            return self._raw_c2s, counter
        return None, 0

    def frame(self, message: dict[str, Any]) -> bytes:
        """A client-to-connector frame: tagged when a session key exists, otherwise an untagged handshake frame."""
        return self.payload_frame(wire_bytes(message))

    def payload_frame(self, payload: bytes) -> bytes:
        """A frame around arbitrary payload BYTES, authenticated with a valid tag (so that only the payload itself can be wrong)."""
        key, counter = self._c2s()
        return raw_frame(payload) if key is None else seal_payload(payload, key, counter, 10**9)

    def s2c_frame(self, message: dict[str, Any]) -> bytes:
        """A connector-to-client frame tagged under the session's connector key at the connector's next counter (a forged or hand-made answer)."""
        key, counter = self.session._tx_key, self.session.tx_counter  # noqa: SLF001
        assert key is not None, "the connector has not latched yet"
        self.session.tx_counter += 1
        return seal_payload(wire_bytes(message), key, counter, 10**9)

    def authed_frames(self, *messages: dict[str, Any]) -> bytes:
        return b"".join(self.frame(m) for m in messages)


def hello_message(nonce_c: bytes, pid: int = CLIENT_PID, versions: tuple[int, ...] = (3,), want: str = "READ", mid: str | None = None) -> dict[str, Any]:
    return {"client": {"name": "claude-cad-bridge-server", "pid": pid, "version": "0.1.0"}, "id": mid or uuid(1), "nonce_c": b64u_encode(nonce_c),
            "type": "hello", "v": list(versions), "want_class": want}  # fmt: skip


def proofs_for(hello: dict[str, Any], ack: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    """(T, proof_s, proof_c, ok_proof) as the amended construction defines them, for the pids used by the harness."""
    transcript = transcript_hash(hello, ack)
    ps = proof_s(KEY, transcript, CONNECTOR_PID, CLIENT_PID)
    pc = proof_c(KEY, transcript, ps, CLIENT_PID, CONNECTOR_PID)
    return transcript, ps, pc, ok_proof(KEY, transcript, ps, pc)


def auth_message(ack: dict[str, Any], pc: bytes, mid: str | None = None) -> dict[str, Any]:
    return {"id": mid or uuid(2), "proof_c": b64u_encode(pc), "session_id": ack["session_id"], "type": "auth"}


def raw_handshake(harness: Harness, nonce_c: bytes | None = None) -> tuple[dict[str, Any], bytes]:
    """Perform a hand-rolled handshake against harness.session; returns (hello_ack message, auth frame sent). Afterwards ``harness.frame`` tags."""
    nonce = nonce_c or bytes(range(0x40, 0x60))
    hello = hello_message(nonce)
    ack = parse(harness.send(encode_frame(hello)))[0]
    transcript, ps, pc, confirmation = proofs_for(hello, ack)
    assert ack["proof_s"] == b64u_encode(ps), "the connector's proof_s must match the amended construction"
    auth = auth_message(ack, pc)
    reply = parse(harness.send(encode_frame(auth)))[0]
    assert reply["type"] == "auth_ok" and reply["ok_proof"] == b64u_encode(confirmation)
    _, k_c2s, _ = session_keys(KEY, transcript, ps, pc)
    harness._raw_c2s, harness._raw_counter = k_c2s, 0  # noqa: SLF001
    return ack, encode_frame(auth)


def ping(seq: int, n: int | None = None) -> dict[str, Any]:
    return {"id": uuid(1000 + (n if n is not None else seq)), "seq": seq, "type": "ping", "v": 3}


def request(seq: int, tool: str = "cad_list_documents", klass: str = "READ", n: int | None = None, **extra: Any) -> dict[str, Any]:
    message = {"args": {}, "class": klass, "deadline_ms": 10_000, "id": uuid(2000 + (n if n is not None else seq)), "seq": seq, "tool": tool, "type": "request", "v": 3}
    message.update(extra)
    return message


# ---- the vector inputs of docs/AUTOCAD_CONNECTOR_PROTOCOL.md (TV-03, TV-06 ...): K = 00..1f, pids 4242 / 1717
NC, NS, SID = bytes(range(0x40, 0x60)), bytes(range(0x60, 0x80)), bytes(range(0x10, 0x20))
VECTOR_HELLO: dict[str, Any] = {"client": {"name": "claude-cad-bridge-server", "pid": CLIENT_PID, "version": "0.1.0"}, "id": uuid(1),
                                "nonce_c": b64u_encode(NC), "type": "hello", "v": [3], "want_class": "READ"}  # fmt: skip
VECTOR_ACK: dict[str, Any] = {"build": "0.0.0-g1a+fake", "caps": ["cancel", "cursor"], "id": uuid(1),
                              "limits": {"max_frame": 1048576, "max_inflight": 1, "ping_ms": 5000, "read_scanned": 50000, "read_returned": 5000},
                              "max_class": "READ", "nonce_s": b64u_encode(NS), "pid": CONNECTOR_PID, "session_id": b64u_encode(SID), "type": "hello_ack", "v": 3}  # fmt: skip


def vector_session() -> dict[str, bytes]:
    """T, proofs, session secret and the two direction keys of the vector handshake."""
    transcript, ps, pc, ok = proofs_for(VECTOR_HELLO, VECTOR_ACK)
    secret, k_c2s, k_s2c = session_keys(KEY, transcript, ps, pc)
    return {"T": transcript, "proof_s": ps, "proof_c": pc, "ok_proof": ok, "secret": secret, "k_c2s": k_c2s, "k_s2c": k_s2c}
