"""Closed message schemas (PROTOCOL sections 3-5): unknown or missing fields, wrong types and look-alike values are E_SCHEMA."""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from .canonical import b64u_decode
from .errors import MESSAGES, ProtocolError

CLASSES = ("READ", "PROPOSE", "COMMIT")
CLASS_RANK = {name: rank for rank, name in enumerate(CLASSES)}
RESERVED_TYPES = frozenset({"propose", "challenge", "commit", "decision"})  # approval protocol: NOT implemented in v1
CAPS = ("cancel", "cursor")

_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TOOL = re.compile(r"[a-z][a-z0-9_]{0,63}")
_DOC = re.compile(r"[A-Za-z0-9_-]{1,64}")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_VERSION = re.compile(r"[A-Za-z0-9.+-]{1,32}")
SEQ_MAX = 2**31 - 1
PROTOCOL_VERSION = 3  # the integer token 3 (3.0 is a float and is refused by the decoder)
Check = Callable[[Any], None]


def _bad() -> ProtocolError:
    return ProtocolError("E_SCHEMA")


def integer(lo: int, hi: int) -> Check:
    def check(value: Any) -> None:
        if type(value) is not int or not lo <= value <= hi:  # bool is NOT accepted
            raise _bad()

    return check


def text(pattern: re.Pattern[str]) -> Check:
    def check(value: Any) -> None:
        if type(value) is not str or not pattern.fullmatch(value):
            raise _bad()

    return check


def b64(length: int) -> Check:
    def check(value: Any) -> None:
        b64u_decode(value, length)

    return check


def const(expected: Any) -> Check:
    def check(value: Any) -> None:
        if type(value) is not type(expected) or value != expected:
            raise _bad()

    return check


def one_of(*allowed: str) -> Check:
    def check(value: Any) -> None:
        if type(value) is not str or value not in allowed:
            raise _bad()

    return check


def boolean(value: Any) -> None:
    if type(value) is not bool:
        raise _bad()


def any_object(value: Any) -> None:
    if type(value) is not dict:
        raise _bad()


def array_of(check: Check, lo: int, hi: int) -> Check:
    def run(value: Any) -> None:
        if type(value) is not list or not lo <= len(value) <= hi:
            raise _bad()
        for item in value:
            check(item)

    return run


def optional_null(check: Check) -> Check:
    def run(value: Any) -> None:
        if value is not None:
            check(value)

    return run


def closed(spec: dict[str, tuple[Check, bool]]) -> Check:
    def run(value: Any) -> None:
        if type(value) is not dict or set(value) - set(spec):
            raise _bad()
        for name, (check, required) in spec.items():
            if name not in value:
                if required:
                    raise _bad()
                continue
            check(value[name])

    return run


_uuid = text(_UUID4)
_hex64 = text(_HEX64)
_cls = one_of(*CLASSES)
_seq = integer(1, SEQ_MAX)

SCHEMAS: dict[str, Check] = {
    "hello": closed({
        "client": (closed({"name": (text(_NAME), True), "pid": (integer(1, SEQ_MAX), True), "version": (text(_VERSION), True)}), True),
        "id": (_uuid, True), "nonce_c": (b64(32), True), "type": (const("hello"), True),
        "v": (array_of(integer(0, 65_535), 1, 8), True), "want_class": (_cls, True),
    }),
    "hello_ack": closed({
        "build": (text(_VERSION), True), "caps": (array_of(one_of(*CAPS), 0, 8), True), "id": (_uuid, True),
        "limits": (closed({
            "max_frame": (integer(1, SEQ_MAX), True), "max_inflight": (integer(1, 1), True), "ping_ms": (integer(1, 3_600_000), True),
            "read_scanned": (integer(1, SEQ_MAX), True), "read_returned": (integer(1, SEQ_MAX), True),
        }), True),
        "max_class": (_cls, True), "nonce_s": (b64(32), True), "pid": (integer(1, SEQ_MAX), True), "proof_s": (b64(32), True),
        "session_id": (b64(16), True), "type": (const("hello_ack"), True), "v": (integer(1, 65_535), True),
    }),
    "auth": closed({"id": (_uuid, True), "proof_c": (b64(32), True), "session_id": (b64(16), True), "type": (const("auth"), True)}),
    "auth_ok": closed({"audit_head": (_hex64, True), "id": (_uuid, True), "ok_proof": (b64(32), True), "type": (const("auth_ok"), True)}),
    "request": closed({
        "args": (any_object, True), "class": (_cls, True), "deadline_ms": (integer(100, 60_000), True), "doc": (text(_DOC), False),
        "id": (_uuid, True), "seq": (_seq, True), "tool": (text(_TOOL), True), "type": (const("request"), True), "v": (const(PROTOCOL_VERSION), True),
    }),
    "response_ok": closed({
        "audit_head": (_hex64, True), "id": (_uuid, True), "next": (text(re.compile(r"[A-Za-z0-9_-]{1,128}")), False), "ok": (const(True), True),
        "result": (any_object, True), "seq": (_seq, True), "truncated": (boolean, True), "type": (const("response"), True), "v": (const(PROTOCOL_VERSION), True),
    }),
    "response_err": closed({
        "audit_head": (_hex64, True),
        "error": (closed({
            "code": (one_of(*MESSAGES), True), "message": (text(re.compile(r"[ -~]{1,120}")), True), "retry_after_ms": (integer(0, 3_600_000), False),
        }), True),
        "id": (optional_null(_uuid), True), "ok": (const(False), True), "seq": (optional_null(_seq), True),
        "type": (const("response"), True), "v": (const(PROTOCOL_VERSION), True),
    }),
    "cancel": closed({"id": (_uuid, True), "seq": (_seq, True), "target": (_uuid, True), "type": (const("cancel"), True), "v": (const(PROTOCOL_VERSION), True)}),
    "ping": closed({"id": (_uuid, True), "seq": (_seq, True), "type": (const("ping"), True), "v": (const(PROTOCOL_VERSION), True)}),
    "pong": closed({"id": (_uuid, True), "seq": (_seq, True), "type": (const("pong"), True), "v": (const(PROTOCOL_VERSION), True)}),
    # `shutdown` is the FIN of a direction and is valid in BOTH directions (Annex N-10.4); the allowed reasons depend on the sender
    "shutdown": closed({  # connector -> client
        "id": (_uuid, True), "reason": (one_of("disabled", "exit", "fault", "limit"), True), "seq": (_seq, True),
        "type": (const("shutdown"), True), "v": (const(PROTOCOL_VERSION), True),
    }),
    "shutdown_c2s": closed({  # client -> connector (the client can never be "disabled")
        "id": (_uuid, True), "reason": (one_of("exit", "fault", "limit"), True), "seq": (_seq, True),
        "type": (const("shutdown"), True), "v": (const(PROTOCOL_VERSION), True),
    }),
}
TO_CONNECTOR = frozenset({"hello", "auth", "request", "cancel", "ping", "pong", "shutdown"})
TO_CLIENT = frozenset({"hello_ack", "auth_ok", "response", "ping", "pong", "shutdown"})


def validate(message: dict[str, Any], direction: str) -> str:
    """Return the schema name of a valid message or raise ProtocolError (E_SCHEMA / E_CLASS_FORBIDDEN for reserved types)."""
    kind = message.get("type")
    if type(kind) is not str:
        raise _bad()
    if kind in RESERVED_TYPES:
        raise ProtocolError("E_CLASS_FORBIDDEN")
    allowed = TO_CONNECTOR if direction == "to_connector" else TO_CLIENT
    if kind not in allowed:
        raise _bad()
    name = kind
    if kind == "response":
        name = "response_ok" if message.get("ok") is True else "response_err"
    elif kind == "shutdown" and direction == "to_connector":
        name = "shutdown_c2s"
    SCHEMAS[name](message)
    return "shutdown" if name == "shutdown_c2s" else name


def is_valid_shutdown(message: Any, direction: str) -> bool:
    """True iff ``message`` is a valid FIN for the given direction (the exact schema of N-8). Never raises: a `shutdown`-typed message whose
    ``reason`` (or anything else) is malformed - including a non-string ``reason`` - is simply not a valid shutdown."""
    if type(message) is not dict or message.get("type") != "shutdown":
        return False
    try:
        SCHEMAS["shutdown_c2s" if direction == "to_connector" else "shutdown"](message)
    except ProtocolError:
        return False
    return True


def safe_id(message: Any) -> str | None:
    """The request id only if it is a well-formed UUID (never echo unvalidated input)."""
    value = message.get("id") if type(message) is dict else None
    return value if type(value) is str and _UUID4.fullmatch(value) else None


def safe_seq(message: Any) -> int | None:
    value = message.get("seq") if type(message) is dict else None
    return value if type(value) is int and 1 <= value <= SEQ_MAX else None


def make_uuid4(raw16: bytes) -> str:
    b = bytearray(raw16)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = bytes(b).hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
