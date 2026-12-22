"""Result bounding and sanitising helpers (PROTOCOL section 7, CTL-15): pure functions over already-prepared data."""
from __future__ import annotations

import hashlib
import math
from typing import Any

from .canonical import b64u_decode, b64u_encode, canonical_bytes
from .errors import ProtocolError

MAX_RESULT_TEXT = 4_096
FINITE_LIMIT = 1e12
_STRIP = {cp: None for cp in (*range(0x00, 0x20), *range(0x7F, 0xA0), *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), 0xFEFF)}


def sanitize_text(value: str, limit: int = MAX_RESULT_TEXT) -> tuple[str, bool]:
    """Strip control, bidi-override and zero-width characters and truncate; returns (clean, changed)."""
    clean = value.translate(_STRIP)
    changed = clean != value
    if len(clean) > limit:
        return clean[:limit], True
    return clean, changed


def finite_or_none(value: float) -> tuple[float | None, bool]:
    """Non-finite or absurd magnitudes become null with a flag (JSON has no NaN/Infinity)."""
    if not math.isfinite(value) or abs(value) > FINITE_LIMIT:
        return None, True
    return value, False


def _binding_hash(binding: bytes) -> bytes:
    return hashlib.sha256(binding).digest()[:16]


def make_cursor(next_index: int, binding: bytes) -> str:
    return b64u_encode(next_index.to_bytes(4, "big") + _binding_hash(binding))


def read_cursor(cursor: str, binding: bytes, total: int) -> int:
    """A cursor is valid only for the (session, document, tool, arguments, version) binding it was minted for."""
    try:
        raw = b64u_decode(cursor, 20)
    except ProtocolError:
        raise ProtocolError("E_DOC_CHANGED") from None
    index = int.from_bytes(raw[:4], "big")
    if raw[4:] != _binding_hash(binding) or index > total:
        raise ProtocolError("E_DOC_CHANGED")
    return index


def page_items(items: list[dict[str, Any]], max_bytes: int, binding: bytes, start: int = 0) -> tuple[list[dict[str, Any]], bool, str | None]:
    """Greedy page whose canonical size fits ``max_bytes``; returns (page, truncated, next_cursor)."""
    page: list[dict[str, Any]] = []
    used = 2
    for index in range(start, len(items)):
        size = len(canonical_bytes(items[index])) + 1
        if used + size > max_bytes:
            if not page:
                raise ProtocolError("E_LIMIT")
            return page, True, make_cursor(index, binding)
        page.append(items[index])
        used += size
    return page, False, None
