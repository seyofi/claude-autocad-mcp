"""CCB-IPC/3 frames (Annex N-6 / N-7): magic "CCB3" + u32 big-endian length + canonical-JSON payload [+ 32-byte HMAC tag].

* Handshake frames (``hello``, ``hello_ack``, ``auth``, ``auth_ok``) are UNTAGGED: ``magic | u32 N | payload`` with ``N <= 4096``.
* Every other frame is TAGGED: ``magic | u32 N | payload | tag`` with ``tag = HMAC-SHA-256(K_dir, "CCB3-FRAME\\0" | u64(counter) | u32(N) | payload)``.
  The counter is NOT transmitted; it is the receiver's own count of authenticated frames in that direction (starts at 0).

The decoder is lazy (pull-based): bytes are only buffered by ``push``; a frame is examined when ``pull`` is called, under the mode in force at
that moment. Therefore the verdict never depends on how the transport chunked the bytes, and bytes that arrive in the same read as the last
handshake frame are interpreted by the mode the session has switched to (one-way latch ``activate``).
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_bytes, decode_message
from .errors import ProtocolError

MAGIC = b"CCB3"
HEADER_LEN = 8
TAG_LEN = 32
HS_MAX_PAYLOAD = 4_096  # handshake frames only (measured worst case under the closed schemas: 521 bytes)
DEFAULT_MAX_PAYLOAD = 1_048_576
HARD_MAX_PAYLOAD = 4_194_304
COUNTER_LAST = 2**32 - 1  # last counter value a direction can ever use; reserved for `shutdown`
FRAME_TIMEOUT_S = 5.0
LABEL_FRAME = b"CCB3-FRAME\x00"


def frame_tag(key: bytes, counter: int, payload: bytes) -> bytes:
    """The 32-byte tag of one frame. A counter outside [0, 2^32 - 1] cannot be MACed (it can never be produced)."""
    if type(counter) is not int or not 0 <= counter <= COUNTER_LAST:
        raise ValueError("frame counter out of range")
    return hmac.new(key, LABEL_FRAME + struct.pack(">QI", counter, len(payload)) + payload, hashlib.sha256).digest()


def seal_payload(payload: bytes, key: bytes, counter: int, max_payload: int = DEFAULT_MAX_PAYLOAD) -> bytes:
    """Tagged frame around already-encoded payload bytes (also used to build deliberately malformed-but-authenticated frames in tests)."""
    if not payload:
        raise ProtocolError("E_BAD_JSON")  # N = 0 is never a valid frame
    if len(payload) > min(max_payload, HARD_MAX_PAYLOAD):
        raise ProtocolError("E_FRAME_TOO_LARGE")
    return MAGIC + struct.pack(">I", len(payload)) + payload + frame_tag(key, counter, payload)


def encode_tagged_frame(message: dict[str, Any], key: bytes, counter: int, max_payload: int = DEFAULT_MAX_PAYLOAD) -> bytes:
    return seal_payload(canonical_bytes(message), key, counter, max_payload)


def encode_frame(message: dict[str, Any], max_payload: int = HS_MAX_PAYLOAD) -> bytes:
    """An UNTAGGED handshake frame (cap 4096). Nothing else is ever sent untagged."""
    payload = canonical_bytes(message)
    if len(payload) > min(max_payload, HS_MAX_PAYLOAD):
        raise ProtocolError("E_FRAME_TOO_LARGE")
    return MAGIC + struct.pack(">I", len(payload)) + payload


@dataclass(frozen=True)
class Frame:
    message: dict[str, Any] | None = None
    error: ProtocolError | None = None
    counter: int | None = None  # the receive counter value this frame was authenticated at (tagged frames only)
    payload: bytes | None = None  # the exact payload bytes the tag covers (never logged; used for stream digests in tests and evidence)


class FrameDecoder:
    """Incremental, lazy decoder for ONE direction. The size decision is taken from the 8-byte header BEFORE any body byte is stored.

    A frame (header, payload and tag) must complete within ``timeout`` seconds of its first byte (slow-loris defence); the caller drives time
    through ``check_timeout()`` with an injected clock, and bytes that arrive after expiry kill the decoder. After a fatal error the decoder is
    dead: it consumes nothing, resynchronises nothing and returns the same error. ``activate(key)`` is the one-way untagged -> tagged latch.
    """

    def __init__(self, clock: Callable[[], float], max_payload: int = DEFAULT_MAX_PAYLOAD, timeout: float = FRAME_TIMEOUT_S, *,
                 hs_max_payload: int = HS_MAX_PAYLOAD) -> None:  # fmt: skip
        self._clock = clock
        self._max = min(max_payload, HARD_MAX_PAYLOAD)
        self._hs_max = min(hs_max_payload, HS_MAX_PAYLOAD)
        self._timeout = timeout
        self._buf = bytearray()
        self._key: bytes | None = None
        self._started: float | None = None
        self._error: ProtocolError | None = None
        self.tagged = False
        self.rx_counter = 0
        self.mac_computations = 0  # observable: exactly one MAC per received tagged frame (no counter search)
        self.parse_calls = 0  # observable: the JSON parser is called only for authenticated payloads
        self.max_need = 0  # the largest frame (header + payload + tag) ever announced by a header that was accepted

    # ------------------------------------------------------------------ state
    @property
    def dead(self) -> bool:
        return self._error is not None

    @property
    def buffered(self) -> int:
        """Bytes held that have not been consumed by a frame yet (after a returned frame: the bytes that arrived BEHIND it)."""
        return len(self._buf)

    def activate(self, key: bytes, max_payload: int | None = None) -> None:
        """One-way latch (T-1): from now on every frame is tagged under ``key``. It can be set once and never cleared.

        ``max_payload`` (optional) is the negotiated ``limits.max_frame`` for tagged frames; it can only be set here, never raised later."""
        if self.tagged:
            raise RuntimeError("the frame-tagging latch is one-way and can be set once")
        if type(key) is not bytes or len(key) != 32:
            raise ValueError("a direction key is exactly 32 bytes")
        if max_payload is not None:
            self._max = min(max_payload, HARD_MAX_PAYLOAD)
        self._key, self.tagged = key, True

    def _die(self, code: str) -> Frame:
        self._error = ProtocolError(code)
        self._buf.clear()  # nothing is kept or resynchronised after a fatal error
        return Frame(error=self._error)

    # ------------------------------------------------------------------ input
    def push(self, data: bytes) -> None:
        """Store bytes; nothing is parsed here (laziness). Bytes that arrive after the frame deadline kill the decoder."""
        if self._error is not None or not data:
            return
        if self._started is None:
            self._started = self._clock()
        elif self._buf and self._clock() - self._started >= self._timeout:
            self._die("E_BAD_FRAME")
            return
        self._buf += data

    def pull(self) -> Frame | None:
        """The next frame under the CURRENT mode, or None if more bytes are needed. N-7 order: magic, length, size, tag, JSON."""
        if self._error is not None:
            return Frame(error=self._error)
        buf = self._buf
        if not buf:
            self._started = None
            return None
        k = min(len(buf), 4)
        if bytes(buf[:k]) != MAGIC[:k]:
            return self._die("E_BAD_FRAME")  # incremental: the first differing byte ends it
        if len(buf) < HEADER_LEN:
            return None
        n = int.from_bytes(buf[4:HEADER_LEN], "big")
        if n == 0:
            return self._die("E_BAD_JSON")  # decided from the header; no further byte is read
        if n > (self._max if self.tagged else self._hs_max):
            return self._die("E_FRAME_TOO_LARGE")  # decided from the header, before any body byte is stored
        need = HEADER_LEN + n + (TAG_LEN if self.tagged else 0)
        self.max_need = max(self.max_need, need)
        if len(buf) < need:
            return None
        payload = bytes(buf[HEADER_LEN : HEADER_LEN + n])
        counter: int | None = None
        if self.tagged:
            assert self._key is not None
            if self.rx_counter > COUNTER_LAST:
                return self._die("E_LIMIT")  # no frame can follow counter 2^32 - 1
            self.mac_computations += 1
            if not hmac.compare_digest(frame_tag(self._key, self.rx_counter, payload), bytes(buf[HEADER_LEN + n : need])):
                return self._die("E_FRAME_AUTH")  # the counter does NOT advance; the decoder is dead
            counter = self.rx_counter
            self.rx_counter += 1
        del buf[:need]
        self._started = self._clock() if buf else None
        self.parse_calls += 1
        try:
            return Frame(message=decode_message(payload), counter=counter, payload=payload)
        except ProtocolError as err:
            if err.fatal:
                return self._die(err.code)
            return Frame(error=err, counter=counter, payload=payload)  # non-fatal (E_SCHEMA limits): the frame was fully consumed and authenticated

    def feed(self, data: bytes) -> list[Frame]:
        """Convenience: push and pull everything available under the mode that is in force during this call (no mode switch inside)."""
        self.push(data)
        out: list[Frame] = []
        while True:
            frame = self.pull()
            if frame is None:
                return out
            out.append(frame)
            if frame.error is not None and self.dead:
                return out

    def check_timeout(self) -> None:
        if self._error is None and self._started is not None and self._buf and self._clock() - self._started >= self._timeout:
            self._die("E_BAD_FRAME")
            raise ProtocolError("E_BAD_FRAME")
