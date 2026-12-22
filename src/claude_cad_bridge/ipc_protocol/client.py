"""Client-side (MCP server end) protocol state machine, transport-free. It verifies the connector instead of trusting it (CCB-IPC/3).

After ``auth_ok`` verified, every frame in both directions is tagged; a fatal error ends the session and sends NOTHING. The client keeps one
outcome per request (N-11): ANSWERED_OK, ANSWERED_ERROR:<code>, ABORTED_SESSION_ENDED (the peer's FIN arrived without an answer) or
ABORTED_SESSION_FAILED (the session failed first) - both ABORTED outcomes mean "outcome unknown", and an outcome never changes once set.
"""
from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Any

from .canonical import b64u_decode, b64u_encode
from .errors import MESSAGES, ProtocolError
from .framing import COUNTER_LAST, DEFAULT_MAX_PAYLOAD, FRAME_TIMEOUT_S, HARD_MAX_PAYLOAD, Frame, FrameDecoder, encode_frame, encode_tagged_frame
from .handshake import key_is_sane, ok_proof, proof_c, proof_s, proofs_equal, session_keys, transcript_hash
from .messages import CAPS, PROTOCOL_VERSION, is_valid_shutdown, make_uuid4, validate

CLIENT_FIN_REASONS = ("exit", "fault", "limit")
HANDSHAKE_TYPES = ("hello", "hello_ack", "auth", "auth_ok")
HANDSHAKE_TIMEOUT_S = 5.0
SHUTDOWN_GRACE_S = 5.0


class ClientSession:
    """Builds hello/auth/requests, verifies hello_ack proofs and bounds, correlates responses (id and seq echo), runs the FIN machine."""

    def __init__(self, key: bytes, pid: int, clock: Callable[[], float], rng: Callable[[int], bytes] = secrets.token_bytes, *,
                 expected_connector_pid: int, offered: tuple[int, ...] = (3,), want_class: str = "READ",
                 max_frame: int = DEFAULT_MAX_PAYLOAD, counter_last: int = COUNTER_LAST, grace_s: float = SHUTDOWN_GRACE_S,
                 frame_timeout_s: float = FRAME_TIMEOUT_S, auto_reply: bool = True) -> None:  # fmt: skip
        if not key_is_sane(key):  # K-2: a missing, short or constant key is refused, never used
            raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
        self._key, self._pid, self._clock, self._rng = key, pid, clock, rng
        self._expected_connector_pid = expected_connector_pid
        self._offered = offered
        self._want_class = want_class
        self._decoder = FrameDecoder(clock, max_frame, frame_timeout_s)
        self._max_frame = max_frame
        self._counter_last = counter_last
        self._grace_s = grace_s
        self._auto_reply = auto_reply  # False holds the half-closed state (our FIN still owed): N-13 TR-7
        self.state = "NEW"  # NEW | AWAIT_ACK | AWAIT_OK | READY | CLOSED
        self.tx_state = "OPEN"
        self.rx_state = "OPEN"
        self.closed = False
        self.close_code: str | None = None
        self.end_result: str | None = None  # "graceful" | "failed"
        self.end_cause: str | None = None
        self._t0 = clock()
        self._grace_started: float | None = None
        self._hello_id = ""
        self._auth_id = ""
        self._hello_obj: dict[str, Any] = {}
        self._transcript = b""
        self._proof_s = b""
        self._proof_c = b""
        self._nonce_c = b""
        self._session_id = b""
        self._seq = 0
        self._send_cap = max_frame
        self._tx_key: bytes | None = None
        self.tx_counter = 0
        self.outcomes: dict[str, str | None] = {}  # request id -> outcome (None while outstanding)
        self._pending: dict[str, int] = {}  # request id -> seq
        self.output = b""  # bytes the session produced on its own (a limit FIN); the transport should drain them with take_output()
        self.audit: list[dict[str, Any]] = []  # client-side metadata events (no payloads, tags or keys)
        self.observed_heads: list[str] = []
        self.negotiated_version = 0
        self.limits: dict[str, int] = {}

    # ------------------------------------------------------------------ observables
    @property
    def phase(self) -> str:
        if self.state in ("NEW", "AWAIT_ACK", "AWAIT_OK"):
            return "HANDSHAKE"
        if self.state == "READY":
            return "ESTABLISHED"
        return "TERMINATED" if self.end_result == "graceful" else "FAILED"

    @property
    def rx_counter(self) -> int:
        return self._decoder.rx_counter

    @property
    def decoder(self) -> FrameDecoder:
        return self._decoder

    @property
    def unanswered(self) -> int:
        return sum(1 for outcome in self.outcomes.values() if outcome in (None, "ABORTED_SESSION_ENDED", "ABORTED_SESSION_FAILED"))

    def take_output(self) -> bytes:
        data, self.output = self.output, b""
        return data

    def _log(self, kind: str, **fields: Any) -> None:
        self.audit.append({"type": kind, **fields})

    def _new_id(self) -> str:
        return make_uuid4(self._rng(16))

    # ------------------------------------------------------------------ ending the session
    def _abort_outstanding(self, outcome: str) -> None:
        for rid, current in self.outcomes.items():
            if current is None:
                self.outcomes[rid] = outcome  # set at most once

    def _end(self, result: str, code: str | None = None, cause: str | None = None) -> None:
        if self.closed:
            return
        self._abort_outstanding("ABORTED_SESSION_FAILED" if result != "graceful" else "ABORTED_SESSION_ENDED")
        established = self.state == "READY"
        self.closed, self.state = True, "CLOSED"
        self.close_code, self.end_cause = code, cause
        self.end_result = "graceful" if result == "graceful" else "failed"
        fields: dict[str, Any] = {"result": self.end_result}
        if code is not None:
            fields["code"] = code
        if cause is not None:
            fields["cause"] = cause
        if established:
            fields.update(rx_counter=self._decoder.rx_counter, tx_counter=self.tx_counter)
        if result == "graceful":
            fields["unanswered"] = self.unanswered
        self._log("session_end", **fields)
        if result == "abrupt":
            self._log("abrupt_end", cause=cause or "unknown", rx_counter=self._decoder.rx_counter, tx_counter=self.tx_counter)

    def _fail(self, code: str, cause: str | None = None) -> ProtocolError:
        """Fatal: the session is FAILED and NOTHING is sent."""
        if code == "E_FRAME_AUTH":
            self._log("frame_auth_failure", counter=self._decoder.rx_counter)
        self._end("failed", code=code, cause=cause)
        return ProtocolError(code)

    def _check_terminated(self) -> None:
        if self.state == "READY" and self.tx_state == "FIN_SENT" and self.rx_state == "FIN_RECEIVED":
            self._end("graceful")

    def disconnect(self) -> None:
        """EOF from the transport (N-10.3): handshake -> FAILED E_AUTH; established and not terminated -> FAILED, audited ``abrupt_end``."""
        if self.closed:
            return
        if self.state != "READY":
            self._end("failed", code="E_AUTH", cause="eof_during_handshake")
            return
        cause = "eof_mid_frame" if self._decoder.buffered else ("eof_before_local_fin" if self.rx_state == "FIN_RECEIVED" else "eof_before_fin")
        self._end("abrupt", cause=cause)

    def write_failed(self) -> None:
        if not self.closed:
            self._end("abrupt", cause="transport_error")

    def tick(self) -> None:
        """Time-driven checks: frame timeout, handshake deadline, shutdown grace. Nothing is ever sent on a failure."""
        if self.closed:
            return
        try:
            self._decoder.check_timeout()
        except ProtocolError as err:
            self._end("failed", code=err.code, cause="frame_timeout")
            return
        now = self._clock()
        if self.state != "READY":
            if self.state != "NEW" and now - self._t0 > HANDSHAKE_TIMEOUT_S:
                self._end("failed", code="E_AUTH", cause="handshake_timeout")
            return
        if self._grace_started is not None and now - self._grace_started >= self._grace_s:
            self._end("abrupt", cause="grace_expired")

    # ------------------------------------------------------------------ sending
    def _send(self, message: dict[str, Any]) -> bytes:
        """One TAGGED frame; the counter is consumed at production. Refused locally (no bytes, nothing consumed) before the latch, after our FIN
        and after the end (S-9). Raises ``E_FRAME_TOO_LARGE`` for a payload above the negotiated cap without consuming anything."""
        if self.state != "READY" or self.tx_state != "OPEN" or self._tx_key is None:
            raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
        frame = encode_tagged_frame(message, self._tx_key, self.tx_counter, self._send_cap)
        self.tx_counter += 1
        return frame

    def _limit_guard(self) -> None:
        """C-6: at the reserved counter the only frame that may be sent is `shutdown(limit)`; the original frame is dropped."""
        if self.state == "READY" and self.tx_state == "OPEN" and self.tx_counter >= self._counter_last:
            self.output += self.shutdown("limit")
            raise ProtocolError("E_LIMIT")

    def start(self) -> bytes:
        self._nonce_c = self._rng(32)
        self._hello_id = self._new_id()
        self.state = "AWAIT_ACK"
        self._t0 = self._clock()
        self._hello_obj = {
            "client": {"name": "claude-cad-bridge-server", "pid": self._pid, "version": "0.1.0"}, "id": self._hello_id,
            "nonce_c": b64u_encode(self._nonce_c), "type": "hello", "v": list(self._offered), "want_class": self._want_class,
        }  # fmt: skip
        return encode_frame(self._hello_obj)

    def request(self, tool: str, klass: str, args: dict[str, Any], deadline_ms: int = 10_000, doc: str | None = None) -> tuple[str, bytes]:
        if self.state != "READY" or self.tx_state != "OPEN":
            raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
        self._limit_guard()
        rid, seq = self._new_id(), self._seq + 1
        message: dict[str, Any] = {"args": args, "class": klass, "deadline_ms": deadline_ms, "id": rid, "seq": seq,
                                   "tool": tool, "type": "request", "v": PROTOCOL_VERSION}  # fmt: skip
        if doc is not None:
            message["doc"] = doc
        frame = self._send(message)
        self._seq = seq
        self._pending[rid] = seq
        self.outcomes[rid] = None
        return rid, frame

    def cancel(self, target: str) -> bytes:
        self._limit_guard()
        seq = self._seq + 1
        frame = self._send({"id": self._new_id(), "seq": seq, "target": target, "type": "cancel", "v": PROTOCOL_VERSION})
        self._seq = seq
        return frame

    def ping(self) -> tuple[str, bytes]:
        self._limit_guard()
        seq, pid = self._seq + 1, self._new_id()
        frame = self._send({"id": pid, "seq": seq, "type": "ping", "v": PROTOCOL_VERSION})
        self._seq = seq
        return pid, frame

    def shutdown(self, reason: str = "exit") -> bytes:
        """Local FIN: the last frame this direction ever carries. The session ends when the connector's FIN is in as well (S-1)."""
        if reason not in CLIENT_FIN_REASONS:
            raise ValueError("a client shutdown reason is one of exit / fault / limit")
        if self.closed or self.state != "READY" or self.tx_state != "OPEN":
            return b""
        seq = self._seq + 1
        frame = self._send({"id": self._new_id(), "reason": reason, "seq": seq, "type": "shutdown", "v": PROTOCOL_VERSION})
        self._seq = seq
        self.tx_state = "FIN_SENT"
        if self._grace_started is None:
            self._grace_started = self._clock()
        self._log("shutdown_sent", reason=reason)
        self._check_terminated()
        return frame

    # ------------------------------------------------------------------ receiving
    def receive(self, data: bytes) -> tuple[bytes, list[tuple[Any, ...]]]:
        """Returns (bytes to send, events). Events: ("ready",), ("response", id, ok, payload), ("pong", id), ("shutdown", reason)."""
        out = b""
        events: list[tuple[Any, ...]] = []
        if self.closed:
            if data and self.end_result == "graceful":
                self._log("bytes_after_end")  # S-13: not examined
            return out, events
        if self.state == "READY" and self.rx_state == "FIN_RECEIVED" and data:
            raise self._fail("E_SEQ", "bytes_after_fin")  # S-3: a frame after the connector's FIN; no MAC is computed for it
        self._decoder.push(data)
        while not self.closed:  # lazy: each frame under the mode in force when it is examined (T-7)
            frame = self._decoder.pull()
            if frame is None:
                break
            if frame.error is not None:
                raise self._fail(frame.error.code)
            try:
                out += self._on_message(frame, events)
            except ProtocolError as err:
                raise self._fail(err.code) from None
        return out, events

    def _on_message(self, frame: Frame, events: list[tuple[Any, ...]]) -> bytes:
        message = frame.message or {}
        if self.state == "AWAIT_ACK":
            if validate(message, "to_client") != "hello_ack":
                raise ProtocolError("E_AUTH")
            return self._on_ack(message)
        if self.state == "AWAIT_OK":
            if validate(message, "to_client") != "auth_ok" or message["id"] != self._auth_id:
                raise ProtocolError("E_AUTH")
            expected_ok = ok_proof(self._key, self._transcript, self._proof_s, self._proof_c)
            if not proofs_equal(expected_ok, message["ok_proof"]):  # the connector must prove it accepted exactly OUR proof
                raise ProtocolError("E_AUTH")
            # `audit_head` of auth_ok is NOT recorded: ok_proof does not cover it, so anyone in the path can replace it without K
            # (PF-06 review 001, R-01). Audit anchors are learned from tagged responses only (specification section 11).
            self._latch()
            events.append(("ready",))
            return b""
        return self._on_established(message, frame.counter, events)

    def _latch(self) -> None:
        """T-1: the one-way local transition, made when ok_proof has verified. Keys are derived here and never change."""
        _, k_c2s, k_s2c = session_keys(self._key, self._transcript, self._proof_s, self._proof_c)
        self._decoder.activate(k_s2c, self.limits["max_frame"])  # frames we RECEIVE are tagged with the connector-to-client key
        self._tx_key, self.tx_counter = k_c2s, 0
        self._send_cap = min(self._max_frame, self.limits["max_frame"])
        self.state = "READY"
        self._log("session_start", result="ok")

    def _on_established(self, message: dict[str, Any], counter: int | None, events: list[tuple[Any, ...]]) -> bytes:
        kind = message.get("type")
        fin = is_valid_shutdown(message, "to_client")
        if counter == self._counter_last and not fin:
            raise ProtocolError("E_LIMIT", fatal=True)  # C-6
        if type(kind) is str and kind in HANDSHAKE_TYPES:
            raise ProtocolError("E_AUTH")  # T-8
        name = validate(message, "to_client")
        if name == "ping":
            if self.tx_state != "OPEN":
                return b""
            if self.tx_counter >= self._counter_last:
                return self.shutdown("limit")  # C-6: the reserved counter carries only a shutdown; the pong is not sent
            return self._send({"id": message["id"], "seq": message["seq"], "type": "pong", "v": PROTOCOL_VERSION})
        if name == "pong":
            events.append(("pong", message["id"]))
            return b""
        if name == "shutdown":
            return self._on_peer_shutdown(message, events)
        if name in ("response_ok", "response_err"):
            return self._on_response(name, message, events)
        raise ProtocolError("E_SCHEMA")

    def _on_peer_shutdown(self, message: dict[str, Any], events: list[tuple[Any, ...]]) -> bytes:
        if self._decoder.buffered:
            raise ProtocolError("E_SEQ")  # S-4: bytes behind the FIN are judged before anything is answered
        self.rx_state = "FIN_RECEIVED"
        if self._grace_started is None:
            self._grace_started = self._clock()
        self._abort_outstanding("ABORTED_SESSION_ENDED")  # O-3: the peer ended without answering: the outcome is unknown
        self._log("shutdown_received", unanswered=self.unanswered)
        events.append(("shutdown", message["reason"]))
        out = b""
        if self.tx_state == "OPEN" and self._auto_reply:
            out = self.shutdown("exit")
        self._check_terminated()
        return out

    def _on_ack(self, message: dict[str, Any]) -> bytes:
        if message["id"] != self._hello_id or message["v"] not in self._offered:
            raise ProtocolError("E_VERSION_UNSUPPORTED")
        if message["pid"] != self._expected_connector_pid:
            raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
        session_id = b64u_decode(message["session_id"], 16)
        transcript = transcript_hash(self._hello_obj, message)  # over OUR hello as sent and the received hello_ack minus proof_s
        expected = proof_s(self._key, transcript, message["pid"], self._pid)
        if not proofs_equal(expected, message["proof_s"]):
            raise ProtocolError("E_AUTH")
        # Defence in depth (C12): since the amendment the proof DOES authenticate every negotiated parameter, so these bounds can
        # only matter against a connector that holds the key and is itself buggy or compromised; they are no longer load-bearing.
        limits = message["limits"]
        if message["max_class"] != "READ" or set(message["caps"]) - set(CAPS):
            raise ProtocolError("E_CLASS_FORBIDDEN" if message["max_class"] != "READ" else "E_SCHEMA")
        if not (1_024 <= limits["max_frame"] <= HARD_MAX_PAYLOAD) or limits["ping_ms"] != 5_000 or limits["read_scanned"] > 50_000 or limits["read_returned"] > 5_000:
            raise ProtocolError("E_SCHEMA")
        self.negotiated_version, self.limits, self._session_id = message["v"], limits, session_id
        self._auth_id = self._new_id()
        self.state = "AWAIT_OK"
        self._transcript, self._proof_s = transcript, expected
        self._proof_c = proof_c(self._key, transcript, expected, self._pid, message["pid"])
        return encode_frame({"id": self._auth_id, "proof_c": b64u_encode(self._proof_c), "session_id": b64u_encode(session_id), "type": "auth"})

    def _on_response(self, name: str, message: dict[str, Any], events: list[tuple[Any, ...]]) -> bytes:
        self.observed_heads.append(message["audit_head"])
        rid, seq = message["id"], message["seq"]
        if rid is None:  # connection-level error before an id could be parsed
            raise ProtocolError(message["error"]["code"])
        if rid not in self._pending or self._pending[rid] != seq:
            raise ProtocolError("E_SCHEMA")  # unsolicited, duplicated or mismatching response: never trusted
        del self._pending[rid]
        if name == "response_ok":
            if self.outcomes.get(rid) is None:
                self.outcomes[rid] = "ANSWERED_OK"
            events.append(("response", rid, True, message))
        else:
            if message["error"]["message"] != MESSAGES[message["error"]["code"]]:
                raise ProtocolError("E_SCHEMA")
            if self.outcomes.get(rid) is None:
                self.outcomes[rid] = "ANSWERED_ERROR:" + message["error"]["code"]
            events.append(("response", rid, False, message))
        return b""
