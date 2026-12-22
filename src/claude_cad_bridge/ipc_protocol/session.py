"""Connector-side protocol state machine (transport-free): handshake, per-message authentication, ordering, replay, class ceiling,
deadlines, the two-way `shutdown` half-close machine and audit (CCB-IPC/3, Annex N).

Everything is driven by byte strings and an injected clock, so it can be exercised against an in-memory fake peer. It is a
MODEL of the specified behaviour; it does not and cannot prove anything about Windows pipes, AutoCAD or process identity.

Session life (N-10): HANDSHAKE -> ESTABLISHED (one-way latch, atomic with emitting ``auth_ok``) -> TERMINATED (both FINs) or FAILED.
After the latch every frame is tagged; after any fatal error NOTHING is sent. ``state`` keeps the G1A names (AWAIT_HELLO, AWAIT_AUTH,
READY = ESTABLISHED including the half-closed states, CLOSED = TERMINATED or FAILED); ``tx_state`` / ``rx_state`` carry the half-close.
"""
from __future__ import annotations

import hashlib
import secrets
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .audit import AuditChain
from .canonical import b64u_decode, b64u_encode
from .errors import MESSAGES, ProtocolError
from .framing import COUNTER_LAST, DEFAULT_MAX_PAYLOAD, FRAME_TIMEOUT_S, Frame, FrameDecoder, encode_frame, encode_tagged_frame
from .handshake import SUPPORTED_VERSIONS, AuthThrottle, key_is_sane, ok_proof, proof_c, proof_s, proofs_equal, select_version, session_keys, transcript_hash
from .messages import CAPS, CLASS_RANK, PROTOCOL_VERSION, RESERVED_TYPES, is_valid_shutdown, make_uuid4, safe_id, safe_seq, validate

NONCE_MEMORY = 4_096
MAX_SEEN_IDS = 65_536
HANDSHAKE_TIMEOUT_S = 5.0
SHUTDOWN_GRACE_S = 5.0
HEARTBEAT_S = 5.0
HEARTBEAT_MISSES = 3
IDLE_DISABLE_S = 3_600.0
BUSY_RETRY_MS = 200
CONNECTOR_FIN_REASONS = ("disabled", "exit", "fault", "limit")
HANDSHAKE_TYPES = ("hello", "hello_ack", "auth", "auth_ok")


class Task(Protocol):
    """A unit of work executed in slices (models the main-thread Idle pump); ``step`` returns None until finished."""

    def step(self) -> TaskResult | None: ...

    def abort(self) -> None: ...


@dataclass(frozen=True)
class TaskResult:
    data: dict[str, Any]
    truncated: bool = False
    next_cursor: str | None = None


@dataclass(frozen=True)
class ToolDef:
    name: str
    klass: str
    make_task: Callable[[dict[str, Any], dict[str, Any]], Task]


@dataclass(frozen=True)
class PeerInfo:
    """What the operating system would report about the other end (supplied by the fake transport in tests)."""

    pid: int
    image: str = ""
    cmdline: str = ""


@dataclass
class ConnectorConfig:
    key: bytes
    pid: int
    clock: Callable[[], float]
    utc_now: Callable[[], str]
    rng: Callable[[int], bytes] = secrets.token_bytes
    build: str = "0.0.0-g1a-fake"
    max_class: str = "READ"
    tools: dict[str, ToolDef] = field(default_factory=dict)
    max_frame: int = DEFAULT_MAX_PAYLOAD
    expected_image: str | None = None
    expected_cmdline_part: str | None = None
    audit_sink: Callable[[str], None] | None = None
    audit_salt: bytes = b"g1a-test-salt"
    target_dotnet_major: int = 8
    read_scanned: int = 50_000
    read_returned: int = 5_000
    # Testability parameters (N-13 TR-1/TR-7): constructor-only, never reachable from the wire, a message or a configuration file.
    counter_last: int = COUNTER_LAST
    grace_s: float = SHUTDOWN_GRACE_S
    frame_timeout_s: float = FRAME_TIMEOUT_S
    auto_reply: bool = True  # False holds the half-closed state (our FIN is still owed) so that S-2 / S-3 can be observed


class Connector:
    """Listener model: enable/disable, one active session, shared throttle, nonce memory and session-id uniqueness."""

    def __init__(self, config: ConnectorConfig) -> None:
        self.config = config
        self.audit = AuditChain(config.audit_sink)
        self.throttle = AuthThrottle()
        self.enabled = False
        self.active: ConnectorSession | None = None
        self._nonces: OrderedDict[bytes, None] = OrderedDict()
        self._session_ids: set[bytes] = set()

    def enable(self, host_dotnet_major: int) -> None:
        if host_dotnet_major != self.config.target_dotnet_major:
            self._note("enable_refused", "E_TARGET_MISMATCH")
            raise ProtocolError("E_TARGET_MISMATCH")
        if not key_is_sane(self.config.key):  # K-1 / K-2: a missing, short or constant key is a defect: fail closed, no listener
            self._note("enable_refused", "E_INTERNAL")
            raise ProtocolError("E_INTERNAL")
        self.enabled = True
        self._note("enabled", "ok")

    def disable(self, reason: str = "disabled") -> bytes:
        """Stop accepting and begin the graceful end of the active session (our FIN); the session ends when the peer's FIN arrives."""
        self.enabled = False
        out = self.active.shutdown(reason) if self.active is not None and not self.active.closed else b""
        self._note("disabled", "ok")
        return out

    def accept(self, peer: PeerInfo) -> ConnectorSession:
        """Models the operating-system level refusals (disabled, busy, lock-out); the pipe itself is NOT modelled."""
        if not self.enabled:
            raise ProtocolError("E_CONNECTOR_DISABLED")
        if self.active is not None and not self.active.closed:
            raise ProtocolError("E_BUSY_CLIENT")
        self.throttle.check(self.config.clock())
        self.active = ConnectorSession(self, peer)
        return self.active

    def remember_nonce(self, nonce: bytes) -> None:
        if nonce in self._nonces:
            raise ProtocolError("E_AUTH")
        self._nonces[nonce] = None
        while len(self._nonces) > NONCE_MEMORY:
            self._nonces.popitem(last=False)

    def new_session_id(self) -> bytes:
        for _ in range(8):
            candidate = self.config.rng(16)
            if candidate not in self._session_ids:
                self._session_ids.add(candidate)
                return candidate
        raise ProtocolError("E_INTERNAL")

    def _note(self, kind: str, result: str) -> None:
        try:
            self.audit.append(type=kind, ts_utc=self.config.utc_now(), result=result)
        except ProtocolError:
            pass  # best effort for non-operation records


class ConnectorSession:
    def __init__(self, connector: Connector, peer: PeerInfo) -> None:
        self._conn = connector
        self._cfg = connector.config
        self.peer = peer
        self._decoder = FrameDecoder(self._cfg.clock, self._cfg.max_frame, self._cfg.frame_timeout_s)
        self.state = "AWAIT_HELLO"  # AWAIT_HELLO | AWAIT_AUTH | READY (established, incl. half-closed) | CLOSED (terminated or failed)
        self.tx_state = "OPEN"  # OPEN | FIN_SENT          (meaningful once READY)
        self.rx_state = "OPEN"  # OPEN | FIN_RECEIVED      (meaningful once READY)
        self.closed = False
        self.close_code: str | None = None  # the fatal code of a failed session; None for a graceful or abrupt end
        self.end_result: str | None = None  # "graceful" | "failed"
        self.end_cause: str | None = None
        now = self._cfg.clock()
        self._t0 = self._last_in = self._last_request = now
        self._grace_started: float | None = None
        self._in_seq = 0
        self._out_seq = 0
        self.tx_counter = 0
        self._tx_key: bytes | None = None
        self._ids: set[str] = set()
        self._task: Task | None = None
        self._pending: dict[str, Any] | None = None
        self._session_id = b""
        self._nonce_c = b""
        self._nonce_s = b""
        self._transcript = b""
        self._proof_s = b""
        self.handled_requests = 0  # number of requests whose handler actually started (test observable)

    # ------------------------------------------------------------------ observables
    @property
    def phase(self) -> str:
        if self.state in ("AWAIT_HELLO", "AWAIT_AUTH"):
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

    # ------------------------------------------------------------------ helpers
    def _audit(self, **fields: Any) -> dict[str, Any]:
        fields.setdefault("ts_utc", self._cfg.utc_now())
        if self._session_id:
            fields.setdefault("session_id", b64u_encode(self._session_id))
        return self._conn.audit.append(**fields)

    def _audit_soft(self, **fields: Any) -> None:
        try:
            self._audit(**fields)
        except (ProtocolError, ValueError):
            pass

    def _doc_hash(self, doc: str | None) -> str | None:
        return None if doc is None else hashlib.sha256(self._cfg.audit_salt + doc.encode("utf-8")).hexdigest()[:16]

    def _new_id(self) -> str:
        return make_uuid4(self._cfg.rng(16))

    def _send(self, message: dict[str, Any]) -> bytes:
        """Produce one TAGGED frame: the counter is consumed at production and never reused (C-3). Refused locally - no bytes, no counter -
        once our FIN is sent or the session is over (S-9). At the reserved counter only `shutdown` may be sent (C-6)."""
        if self.state != "READY" or self.tx_state != "OPEN" or self._tx_key is None:
            return b""
        if self.tx_counter >= self._cfg.counter_last and message.get("type") != "shutdown":
            return self.shutdown("limit")  # the frame is dropped: the peer learns it through the FIN (outcome unknown, N-11)
        frame = encode_tagged_frame(message, self._tx_key, self.tx_counter, self._cfg.max_frame)  # may raise before anything is consumed
        self.tx_counter += 1
        return frame

    def _error(self, code: str, mid: str | None, seq: int | None, retry_after_ms: int | None = None) -> bytes:
        error: dict[str, Any] = {"code": code, "message": MESSAGES[code]}
        if retry_after_ms is not None:
            error["retry_after_ms"] = retry_after_ms
        return self._send({"audit_head": self._conn.audit.head, "error": error, "id": mid, "ok": False, "seq": seq, "type": "response", "v": PROTOCOL_VERSION})

    # ------------------------------------------------------------------ ending the session
    def _end(self, result: str, code: str | None = None, cause: str | None = None) -> None:
        """Leave the session for good. ``result``: graceful (both FINs) | failed (a fatal error) | abrupt (EOF, timer or write failure)."""
        if self.closed:
            return
        if self._task is not None:
            self._abort_task()
        established = self.state == "READY"
        self.closed, self.state = True, "CLOSED"
        self.close_code, self.end_cause = code, cause
        self.end_result = "graceful" if result == "graceful" else "failed"
        fields: dict[str, Any] = {"type": "session_end", "result": self.end_result}
        if code is not None:
            fields["code"] = code
        if cause is not None:
            fields["cause"] = cause
        if established:
            fields.update(rx_counter=self._decoder.rx_counter, tx_counter=self.tx_counter)
        self._audit_soft(**fields)
        if result == "abrupt":
            self._audit_soft(type="abrupt_end", cause=cause or "unknown", rx_counter=self._decoder.rx_counter, tx_counter=self.tx_counter)

    def _fatal(self, code: str, cause: str | None = None) -> bytes:
        """Fatal protocol failure: audited, the session is FAILED, NOTHING is sent (no error frame, no shutdown - T-9, N-10.5)."""
        if code == "E_FRAME_AUTH":
            self._audit_soft(type="frame_auth_failure", counter=self._decoder.rx_counter)
        self._end("failed", code=code, cause=cause)
        return b""

    def _check_terminated(self) -> None:
        if self.state == "READY" and self.tx_state == "FIN_SENT" and self.rx_state == "FIN_RECEIVED":
            self._end("graceful")

    def _abort_task(self) -> None:
        task, self._task, self._pending = self._task, None, None
        if task is not None:
            try:
                task.abort()
            except Exception:  # an aborting task must never break the session
                pass

    def disconnect(self) -> None:
        """The transport reported EOF / a broken pipe (N-10.3): handshake -> FAILED E_AUTH; established -> FAILED, audited ``abrupt_end``."""
        if self.closed:
            return
        if self.state != "READY":
            self._audit_soft(type="auth", result="E_AUTH", reason="eof_during_handshake")
            self._end("failed", code="E_AUTH", cause="eof_during_handshake")
            return
        cause = "eof_mid_frame" if self._decoder.buffered else ("eof_before_local_fin" if self.rx_state == "FIN_RECEIVED" else "eof_before_fin")
        self._end("abrupt", cause=cause)

    def write_failed(self) -> None:
        """A write to the transport failed: the consumed counters stay consumed and the session is over (W-2)."""
        if not self.closed:
            self._end("abrupt", cause="transport_error")

    def shutdown(self, reason: str) -> bytes:
        """Local FIN. Answers a request in flight first (O-1, ``E_SHUTDOWN``), then sends `shutdown` at the next counter; the session ends
        when the peer's FIN is also in (S-1). Before the latch nothing is sent (no oracle) and the attempt simply ends."""
        if reason not in CONNECTOR_FIN_REASONS:
            raise ValueError("a connector shutdown reason is one of disabled / exit / fault / limit")
        if self.closed:
            return b""
        if self.state != "READY":
            self._audit_soft(type="auth", result="E_SHUTDOWN", reason="shutdown_" + reason)
            self._end("failed", code="E_SHUTDOWN", cause="shutdown_before_auth")
            return b""
        if self.tx_state != "OPEN":
            return b""
        out = b""
        if self._pending is not None:
            if self.tx_counter < self._cfg.counter_last:
                out += self._abort_with("E_SHUTDOWN")
            else:
                self._abort_task()  # no counter is left for an answer: the FIN below is the only frame that can be sent
        self._out_seq += 1
        out += self._send({"id": self._new_id(), "reason": reason, "seq": self._out_seq, "type": "shutdown", "v": PROTOCOL_VERSION})
        self.tx_state = "FIN_SENT"
        if self._grace_started is None:
            self._grace_started = self._cfg.clock()
        self._audit_soft(type="shutdown_sent", reason=reason)
        self._check_terminated()
        return out

    # ------------------------------------------------------------------ input
    def receive(self, data: bytes) -> bytes:
        if self.closed:
            if data and self.end_result == "graceful":
                self._audit_soft(type="bytes_after_end")  # S-13: the transport is being closed; the bytes are not examined
            return b""
        self._last_in = self._cfg.clock()
        if self.state == "READY" and self.rx_state == "FIN_RECEIVED" and data:
            return self._fatal("E_SEQ", "bytes_after_fin")  # S-3: a frame (or any byte) after a FIN; no MAC is computed for it
        self._decoder.push(data)
        out: list[bytes] = []
        while not self.closed:  # lazy: one frame at a time, each under the mode in force when it is examined (T-7)
            frame = self._decoder.pull()
            if frame is None:
                break
            out.append(self._on_error(frame.error, None) if frame.error is not None else self._on_message(frame))
        return b"".join(out)

    def _on_error(self, err: ProtocolError, message: dict[str, Any] | None) -> bytes:
        self._audit_soft(type="reject", result=err.code)
        if self.state != "READY":
            return self._pre_auth_close(err.code, "pre_auth_error")  # no response body before authentication (no oracle)
        if err.fatal:
            return self._fatal(err.code)
        return self._error(err.code, safe_id(message), safe_seq(message), err.retry_after_ms)

    def _pre_auth_close(self, code: str, reason: str) -> bytes:
        self._end("failed", code=code, cause=reason)
        return b""

    def _on_message(self, frame: Frame) -> bytes:
        message = frame.message or {}
        if self.state == "AWAIT_HELLO":
            return self._on_hello(message)
        if self.state == "AWAIT_AUTH":
            return self._on_auth(message)
        return self._on_ready(message, frame.counter)

    # ------------------------------------------------------------------ handshake (untagged frames)
    def _pre_auth_fail(self, code: str, reason: str) -> bytes:
        self._audit_soft(type="auth", result=code, reason=reason)
        return self._pre_auth_close(code, reason)

    def _on_hello(self, message: dict[str, Any]) -> bytes:
        if message.get("type") != "hello":
            return self._pre_auth_fail("E_AUTH", "first_message_not_hello")
        try:
            validate(message, "to_connector")
            self._conn.throttle.check(self._cfg.clock())
            self._check_peer(message["client"]["pid"])
            version = select_version(message["v"], SUPPORTED_VERSIONS)
            nonce_c = b64u_decode(message["nonce_c"], 32)
            self._conn.remember_nonce(nonce_c)
            session_id = self._conn.new_session_id()
        except ProtocolError as err:
            return self._pre_auth_fail(err.code, "hello_rejected")
        self._nonce_c, self._session_id = nonce_c, session_id
        self._nonce_s = self._cfg.rng(32)
        ack: dict[str, Any] = {
            "build": self._cfg.build, "caps": list(CAPS), "id": message["id"],
            "limits": {"max_frame": self._cfg.max_frame, "max_inflight": 1, "ping_ms": int(HEARTBEAT_S * 1000),
                       "read_scanned": self._cfg.read_scanned, "read_returned": self._cfg.read_returned},
            "max_class": self._cfg.max_class, "nonce_s": b64u_encode(self._nonce_s), "pid": self._cfg.pid,
            "session_id": b64u_encode(session_id), "type": "hello_ack", "v": version,
        }  # fmt: skip
        # KG-1: both proofs are bound to the canonical hello and to this hello_ack WITHOUT proof_s (computed next)
        self._transcript = transcript_hash(message, ack)
        self._proof_s = proof_s(self._cfg.key, self._transcript, self._cfg.pid, self.peer.pid)
        ack["proof_s"] = b64u_encode(self._proof_s)
        self.state = "AWAIT_AUTH"
        return encode_frame(ack)

    def _check_peer(self, claimed_pid: int) -> None:
        cfg = self._cfg
        if claimed_pid != self.peer.pid:
            raise ProtocolError("E_CLIENT_REJECTED")
        if cfg.expected_image is not None and self.peer.image != cfg.expected_image:
            raise ProtocolError("E_CLIENT_REJECTED")
        if cfg.expected_cmdline_part is not None and cfg.expected_cmdline_part not in self.peer.cmdline:
            raise ProtocolError("E_CLIENT_REJECTED")

    def _on_auth(self, message: dict[str, Any]) -> bytes:
        if message.get("type") != "auth":
            return self._pre_auth_fail("E_AUTH", "expected_auth")
        try:
            validate(message, "to_connector")
        except ProtocolError as err:
            return self._pre_auth_fail(err.code, "auth_rejected")
        expected = proof_c(self._cfg.key, self._transcript, self._proof_s, self.peer.pid, self._cfg.pid)
        proof_ok = proofs_equal(expected, message["proof_c"])
        session_ok = message["session_id"] == b64u_encode(self._session_id)
        if not (proof_ok and session_ok):
            self._conn.throttle.record_failure(self._cfg.clock())
            return self._pre_auth_fail("E_AUTH", "bad_proof")
        self._audit_soft(type="auth", result="ok", client_pid=self.peer.pid)
        confirmation = ok_proof(self._cfg.key, self._transcript, self._proof_s, expected)  # key confirmation (AM-5)
        auth_ok = encode_frame({"audit_head": self._conn.audit.head, "id": message["id"], "ok_proof": b64u_encode(confirmation), "type": "auth_ok"})
        self._latch(expected)  # T-1: atomic with emitting auth_ok, which is the LAST untagged frame
        return auth_ok

    def _latch(self, proof_c_bytes: bytes) -> None:
        """The irreversible local transition HANDSHAKE -> ESTABLISHED (T-1 ... T-3): derive the direction keys, tag everything from now on."""
        _, k_c2s, k_s2c = session_keys(self._cfg.key, self._transcript, self._proof_s, proof_c_bytes)
        self._decoder.activate(k_c2s)  # frames we RECEIVE are tagged with the client-to-connector key; raises if ever called twice
        self._tx_key, self.tx_counter = k_s2c, 0
        self.state = "READY"
        self._audit_soft(type="session_start", result="ok")

    # ------------------------------------------------------------------ established phase (tagged frames)
    def _on_ready(self, message: dict[str, Any], counter: int | None) -> bytes:
        kind = message.get("type")
        fin = is_valid_shutdown(message, "to_connector")
        if counter == self._cfg.counter_last and not fin:
            return self._on_error(ProtocolError("E_LIMIT", fatal=True), message)  # C-6: the reserved counter carries only a valid shutdown
        if type(kind) is str and kind in HANDSHAKE_TYPES:
            self._audit_soft(type="reject", result="E_AUTH")
            return self._fatal("E_AUTH", "handshake_message_after_auth")  # T-8
        seq = safe_seq(message)
        if type(kind) is str and kind in RESERVED_TYPES:
            if seq == self._in_seq + 1:
                self._in_seq = seq
            return self._on_error(ProtocolError("E_CLASS_FORBIDDEN"), message)
        if seq is None:
            return self._on_error(ProtocolError("E_SCHEMA"), message)
        if seq != self._in_seq + 1:
            return self._on_error(ProtocolError("E_SEQ"), message)
        self._in_seq = seq
        try:
            validate(message, "to_connector")
        except ProtocolError as err:
            if kind == "shutdown":
                self._audit_soft(type="schema_error", code=err.code)  # S-8: not a FIN; the stream continues
            return self._on_error(err, message)
        mid = message["id"]
        if mid in self._ids:
            return self._on_error(ProtocolError("E_REPLAY"), message)
        if len(self._ids) >= MAX_SEEN_IDS:
            return self._on_error(ProtocolError("E_LIMIT", fatal=True), message)
        self._ids.add(mid)
        if kind == "shutdown":
            return self._on_peer_shutdown()
        if self.tx_state != "OPEN":  # after our FIN nothing is answered and nothing is executed (S-9, O-4)
            if kind == "request":
                self._audit_soft(type="request_discarded", cause="after_local_fin")
            return b""
        if kind == "ping":
            return self._send({"id": mid, "seq": seq, "type": "pong", "v": PROTOCOL_VERSION})
        if kind == "pong":
            return b""
        if kind == "cancel":
            if self._pending is not None and self._pending["id"] == message["target"]:
                self._pending["cancel"] = True
            else:
                self._audit_soft(type="cancel_ignored", request_id=message["target"])
            return b""
        return self._on_request(message)

    def _on_peer_shutdown(self) -> bytes:
        """A valid FIN arrived (N-10.3). Bytes already buffered BEHIND it are judged first (S-4), before anything is answered."""
        if self._decoder.buffered:
            return self._fatal("E_SEQ", "bytes_after_fin")
        self.rx_state = "FIN_RECEIVED"
        if self._grace_started is None:
            self._grace_started = self._cfg.clock()
        self._audit_soft(type="shutdown_received")
        out = b""
        if self._pending is not None and self.tx_state == "OPEN":
            out += self._abort_with("E_CANCELLED")  # O-2: the client leaves; its request is cancelled and answered before our FIN
        if self.tx_state == "OPEN" and self._cfg.auto_reply:
            out += self.shutdown("exit")
        self._check_terminated()
        return out

    def _on_request(self, message: dict[str, Any]) -> bytes:
        mid, seq = message["id"], message["seq"]
        tool = self._cfg.tools.get(message["tool"])
        code = None
        if tool is None:
            code = "E_UNKNOWN_TOOL"
        elif message["class"] != tool.klass:
            code = "E_CLASS_MISMATCH"
        elif CLASS_RANK[tool.klass] > CLASS_RANK[self._cfg.max_class]:
            code = "E_CLASS_FORBIDDEN"
        elif self._task is not None:
            self._audit_soft(type="reject", request_id=mid, tool=message["tool"], result="E_BUSY")
            return self._error("E_BUSY", mid, seq, BUSY_RETRY_MS)
        if code is not None:
            self._audit_soft(type="reject", request_id=mid, result=code, **({"tool": message["tool"]} if tool is not None else {}))
            return self._error(code, mid, seq)
        assert tool is not None
        try:
            self._audit(type="begin", request_id=mid, tool=tool.name, **{"class": tool.klass}, doc_id_hash=self._doc_hash(message.get("doc")))
        except ProtocolError:
            return self._error("E_AUDIT_UNAVAILABLE", mid, seq)  # fail closed: nothing was executed
        try:
            task = tool.make_task(message["args"], {"doc": message.get("doc")})
        except ProtocolError as err:
            return self._finish_error(err.code, mid, seq)
        except Exception:
            return self._finish_error("E_INTERNAL", mid, seq)
        self.handled_requests += 1
        self._last_request = self._cfg.clock()
        self._task = task
        self._pending = {"id": mid, "seq": seq, "tool": tool.name, "start": self._last_request,
                         "deadline": self._last_request + message["deadline_ms"] / 1000.0, "cancel": False}  # fmt: skip
        return b""

    # ------------------------------------------------------------------ execution slices and time
    def pump(self) -> bytes:
        """Run one slice of the pending task (models one Idle-pump slice)."""
        if self.closed or self._task is None or self._pending is None:
            return b""
        pending = self._pending
        if pending["cancel"]:
            return self._abort_with("E_CANCELLED")
        if self._cfg.clock() > pending["deadline"]:
            return self._abort_with("E_TIMEOUT")
        try:
            result = self._task.step()
        except ProtocolError as err:
            reply = self._abort_with(err.code)
            if err.code == "E_UNEXPECTED_MODIFICATION":
                self._conn.enabled = False  # the read-only invariant was violated: the connector is latched off
                reply += self.shutdown("fault")  # the answer is delivered (O-1), then the session ends with an explicit FIN, never silently
            return reply
        except Exception:
            return self._abort_with("E_INTERNAL")
        if result is None:
            return b""
        return self._finish_ok(result)

    def _abort_with(self, code: str) -> bytes:
        pending = self._pending
        self._abort_task()
        assert pending is not None
        return self._finish_error(code, pending["id"], pending["seq"], pending=pending)

    def _finish_error(self, code: str, mid: str, seq: int, pending: dict[str, Any] | None = None) -> bytes:
        self._task, self._pending = None, None
        self._audit_soft(type="end", request_id=mid, result=code)
        return self._error(code, mid, seq)

    def _finish_ok(self, result: TaskResult) -> bytes:
        pending = self._pending
        assert pending is not None
        self._task, self._pending = None, None
        self._audit_soft(type="end", request_id=pending["id"], result="ok",
                         duration_ms=int((self._cfg.clock() - pending["start"]) * 1000))  # fmt: skip
        response: dict[str, Any] = {"audit_head": self._conn.audit.head, "id": pending["id"], "ok": True, "result": result.data,
                                    "seq": pending["seq"], "truncated": result.truncated, "type": "response", "v": PROTOCOL_VERSION}  # fmt: skip
        if result.next_cursor is not None:
            response["next"] = result.next_cursor
        try:
            return self._send(response)
        except ProtocolError as err:  # a result that cannot be sent is never sent partially
            code = "E_LIMIT" if err.code == "E_FRAME_TOO_LARGE" else "E_INTERNAL"
            return self._error(code, pending["id"], pending["seq"])

    def tick(self) -> bytes:
        """Time-driven checks: frame timeout, handshake deadline, shutdown grace, heartbeat loss, idle auto-disable."""
        if self.closed:
            return b""
        now = self._cfg.clock()
        try:
            self._decoder.check_timeout()
        except ProtocolError as err:
            self._audit_soft(type="reject", result=err.code)
            return self._fatal(err.code, "frame_timeout") if self.state == "READY" else self._pre_auth_close(err.code, "frame_timeout")
        if self.state != "READY":
            if now - self._t0 > HANDSHAKE_TIMEOUT_S:
                self._audit_soft(type="auth", result="E_AUTH", reason="handshake_timeout")
                self._pre_auth_close("E_AUTH", "handshake_timeout")
            return b""
        if self._grace_started is not None and now - self._grace_started >= self._cfg.grace_s:
            self._end("abrupt", cause="grace_expired")  # S-6: the first FIN started the clock and the other FIN did not arrive in time
            return b""
        if self.tx_state != "OPEN" or self.rx_state != "OPEN":
            return b""  # S-14: no heartbeat after a FIN; the grace timer covers a silent peer
        if now - self._last_in > HEARTBEAT_S * HEARTBEAT_MISSES:
            self._end("abrupt", cause="heartbeat_lost")
            return b""
        if now - self._last_request > IDLE_DISABLE_S:
            self._conn.enabled = False
            return self.shutdown("disabled")
        return b""

