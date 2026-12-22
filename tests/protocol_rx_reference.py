"""Independent straight-line stream receiver ``RX`` of Annex N-8 (CCB-IPC/3) and a driver that computes the same verdict with the PRODUCTION decoder.

``rx_reference`` is written from the normative text only and imports NOTHING from the project: it is the second, structurally different
implementation against which the incremental production decoder is compared (whole, byte-wise and under random chunkings, N-8 "chunking
invariance"). It deliberately ignores every schema rule except what N-8 names, exactly like the text.

Decisions of the decision sheet applied: a receiver does not require canonical encoding; UUID v4 text is the lower-case hyphenated
spelling; ``cap = min(cap, 4194304)`` first; floats and other non-integer number tokens are ``E_BAD_JSON``; ``seq`` is an integer in
[1, 2^31 - 1]; ``v`` is the integer token 3; at the reserved counter the test is "valid shutdown", not the ``type`` field; a ``shutdown``
whose ``reason`` is not a string (list, object, number, null, boolean) is simply not a valid shutdown (it never raises).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct

MAGIC = b"CCB3"
HEADER = 8
TAG = 32
DEFAULT_CAP = 1_048_576
HARD_CAP = 4_194_304
LAST = 2**32 - 1
_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_KEY = re.compile(r"[a-z0-9_]{1,32}")
_REASONS = {"client": ("exit", "fault", "limit"), "connector": ("disabled", "exit", "fault", "limit")}


class _Bad(Exception):
    pass


def _tag(key: bytes, counter: int, payload: bytes) -> bytes:
    return hmac.new(key, b"CCB3-FRAME\x00" + struct.pack(">Q", counter) + struct.pack(">I", len(payload)) + payload, hashlib.sha256).digest()


def _strict(payload: bytes) -> dict:
    """UTF-8, no BOM, unique legal keys, no NaN / Infinity, no float tokens, no huge integers, top level an object (N-7 step 5)."""
    if payload.startswith(b"\xef\xbb\xbf"):
        raise _Bad
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise _Bad from None

    def pairs(items):
        out = {}
        for k, v in items:
            if k in out or not _KEY.fullmatch(k):
                raise _Bad
            out[k] = v
        return out

    def no_constant(_name):
        raise _Bad

    def no_float(_text):
        raise _Bad

    def an_int(text):
        if len(text) > 20:
            raise _Bad
        return int(text)

    if _depth(text) > 16:
        return {}  # L-06: a nesting limit is E_SCHEMA and non-fatal, i.e. OUTSIDE the stream receiver; it is judged before the syntax (as in the base specification)
    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_constant=no_constant, parse_float=no_float, parse_int=an_int)
    except (ValueError, RecursionError):
        raise _Bad from None
    if type(obj) is not dict:
        raise _Bad
    stack = [obj]
    while stack:  # L-11: lone surrogates cannot be encoded as UTF-8
        node = stack.pop()
        if isinstance(node, str):
            try:
                node.encode("utf-8")
            except UnicodeEncodeError:
                raise _Bad from None
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
    return obj


def _depth(text: str) -> int:
    depth = best = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == chr(92):  # the backslash
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string, escaped = True, False
        elif ch in "[{":
            depth += 1
            best = max(best, depth)
            if best > 16:
                return best
        elif ch in "]}":
            depth -= 1
    return best


def valid_shutdown(message: dict, sender: str) -> bool:
    """Exactly the members id (UUID v4 text), reason, seq (integer >= 1), type = "shutdown", v = the integer 3; reason allowed for the sender."""
    if set(message) != {"id", "reason", "seq", "type", "v"} or message["type"] != "shutdown":
        return False
    v, seq, mid, reason = message["v"], message["seq"], message["id"], message["reason"]
    return (type(v) is int and v == 3 and type(seq) is int and 1 <= seq <= 2**31 - 1 and type(mid) is str and _UUID4.fullmatch(mid) is not None
            and type(reason) is str and reason in _REASONS[sender])  # fmt: skip


def rx_reference(key: bytes, data: bytes, sender: str, cap: int = DEFAULT_CAP, last: int = LAST) -> tuple[list[str], tuple[str, str | None]]:
    """RX(key, bytes) -> (SHA-256 hex of every accepted payload, (verdict, cause)). Verdicts: GRACEFUL, ABRUPT and the fatal error codes."""
    cap = min(cap, HARD_CAP)
    pos, counter, accepted = 0, 0, []
    while True:
        rest = len(data) - pos
        if rest == 0:
            return accepted, ("ABRUPT", "eof_before_fin")
        k = min(rest, 4)
        if data[pos : pos + k] != MAGIC[:k]:
            return accepted, ("E_BAD_FRAME", None)
        if rest < HEADER:
            return accepted, ("ABRUPT", "eof_mid_frame")
        n = int.from_bytes(data[pos + 4 : pos + 8], "big")
        if n == 0:
            return accepted, ("E_BAD_JSON", None)
        if n > cap:
            return accepted, ("E_FRAME_TOO_LARGE", None)
        end = pos + HEADER + n + TAG
        if end > len(data):
            return accepted, ("ABRUPT", "eof_mid_frame")
        payload, got = data[pos + HEADER : pos + HEADER + n], data[pos + HEADER + n : end]
        if not hmac.compare_digest(_tag(key, counter, payload), got):
            return accepted, ("E_FRAME_AUTH", None)
        used, counter = counter, counter + 1
        try:
            message = _strict(payload)
        except _Bad:
            return accepted, ("E_BAD_JSON", None)
        fin = valid_shutdown(message, sender)
        if used == last and not fin:
            return accepted, ("E_LIMIT", None)
        accepted.append(hashlib.sha256(payload).hexdigest())
        pos = end
        if fin:
            return (accepted, ("GRACEFUL", None)) if pos == len(data) else (accepted, ("E_SEQ", "bytes_after_fin"))


def rx_production(key: bytes, chunks, sender: str, cap: int = DEFAULT_CAP, last: int = LAST, clock=lambda: 0.0) -> tuple[list[str], tuple[str, str | None]]:
    """The same verdict computed with the PRODUCTION lazy decoder fed with the given chunks (incremental, one frame at a time)."""
    from claude_cad_bridge.ipc_protocol.framing import FrameDecoder
    from claude_cad_bridge.ipc_protocol.messages import is_valid_shutdown

    direction = "to_connector" if sender == "client" else "to_client"
    decoder = FrameDecoder(clock, max_payload=cap)
    decoder.activate(key)
    accepted: list[str] = []
    fin = False
    for chunk in chunks:
        if fin:
            if chunk:
                return accepted, ("E_SEQ", "bytes_after_fin")
            continue
        decoder.push(chunk)
        while True:
            frame = decoder.pull()
            if frame is None:
                break
            if frame.error is not None and decoder.dead:
                return accepted, (frame.error.code, None)
            is_fin = frame.message is not None and is_valid_shutdown(frame.message, direction)
            if frame.counter == last and not is_fin:
                return accepted, ("E_LIMIT", None)
            accepted.append(hashlib.sha256(frame.payload or b"").hexdigest())
            if is_fin:
                fin = True
                if decoder.buffered:
                    return accepted, ("E_SEQ", "bytes_after_fin")
                break
    if fin:
        return accepted, ("GRACEFUL", None)
    return accepted, ("ABRUPT", "eof_mid_frame" if decoder.buffered else "eof_before_fin")


def chunked(data: bytes, cuts) -> list[bytes]:
    """Split ``data`` at the given offsets (sorted, within the data)."""
    edges = [0, *sorted(set(c for c in cuts if 0 < c < len(data))), len(data)]
    return [data[a:b] for a, b in zip(edges, edges[1:])]
