"""Strict JSON decoding, canonical encoding and base64url helpers (PROTOCOL sections 2 and 5)."""
from __future__ import annotations

import base64
import json
import re
from typing import Any

from .errors import ProtocolError

MAX_DEPTH = 16
MAX_STRING = 65_536
MAX_ARRAY = 10_000
MAX_INT_DIGITS = 20
KEY_RE = re.compile(r"[a-z0-9_]{1,32}")
_B64U_RE = re.compile(r"[A-Za-z0-9_-]+")


def _reject_floats(root: Any) -> None:
    """CCB-IPC/3 N-1: there are no floats in any message of this protocol (control fields are integers, geometry travels as strings)."""
    stack = [root]
    while stack:
        node = stack.pop()
        if type(node) is float:
            raise ProtocolError("E_BAD_JSON")
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def canonical_bytes(obj: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, no NaN/Infinity and no floats at all (the form that is hashed and framed)."""
    _reject_floats(obj)
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):  # UnicodeEncodeError is a ValueError
        raise ProtocolError("E_BAD_JSON") from None


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str, length: int) -> bytes:
    """Canonical unpadded base64url of exactly ``length`` bytes (rejects padding, bad alphabet, non-zero trailing bits)."""
    if not isinstance(text, str) or not _B64U_RE.fullmatch(text):
        raise ProtocolError("E_SCHEMA")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise ProtocolError("E_SCHEMA") from None
    if len(raw) != length or b64u_encode(raw) != text:
        raise ProtocolError("E_SCHEMA")
    return raw


def _max_depth(text: str) -> int:
    depth = best = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            best = max(best, depth)
            if best > MAX_DEPTH:
                return best
        elif ch in "]}":
            depth -= 1
    return best


def _reject_constant(_name: str) -> Any:
    raise ProtocolError("E_BAD_JSON")


def _parse_int(text: str) -> int:
    if len(text) > MAX_INT_DIGITS:
        raise ProtocolError("E_BAD_JSON")
    return int(text)


def _reject_float(_text: str) -> Any:
    """Any number token that is not an integer (``1.5``, ``1e3``, ``3.0``, ``-0.0``) is refused: there are no floats in CCB-IPC/3."""
    raise ProtocolError("E_BAD_JSON")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out or not KEY_RE.fullmatch(key):
            raise ProtocolError("E_BAD_JSON")
        out[key] = value
    return out


def _walk_limits(root: Any) -> None:
    stack = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if len(node) > MAX_STRING:
                raise ProtocolError("E_SCHEMA")
            try:
                node.encode("utf-8")  # lone surrogates cannot be encoded
            except UnicodeEncodeError:
                raise ProtocolError("E_BAD_JSON") from None
        elif isinstance(node, list):
            if len(node) > MAX_ARRAY:
                raise ProtocolError("E_SCHEMA")
            stack.extend(node)
        elif isinstance(node, dict):
            stack.extend(node.values())


def decode_message(payload: bytes) -> dict[str, Any]:
    """Order of checks: BOM/UTF-8 (E_BAD_JSON) -> nesting depth (E_SCHEMA) -> syntax, duplicate/illegal keys, NaN/Infinity,
    floats, huge integers, a top level that is not an object (E_BAD_JSON) -> string/array limits, lone surrogates (E_SCHEMA / E_BAD_JSON).

    A receiver does not require canonical encoding (the frame tag already covers the exact bytes); it only requires valid strict JSON."""
    if payload.startswith(b"\xef\xbb\xbf"):
        raise ProtocolError("E_BAD_JSON")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ProtocolError("E_BAD_JSON") from None
    if _max_depth(text) > MAX_DEPTH:
        raise ProtocolError("E_SCHEMA")
    try:
        obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant, parse_int=_parse_int, parse_float=_reject_float)
    except (ValueError, RecursionError):
        raise ProtocolError("E_BAD_JSON") from None
    if not isinstance(obj, dict):
        raise ProtocolError("E_BAD_JSON")  # N-7 step 5 (decision sheet row 6): a top-level value that is not an object is not acceptable JSON
    _walk_limits(obj)
    return obj
