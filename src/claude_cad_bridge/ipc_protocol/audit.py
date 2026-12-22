"""Hash-chained, metadata-only audit records (PROTOCOL section 11, ARCHITECTURE AD-12): tamper-EVIDENT, not tamper-proof."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_bytes, decode_message
from .errors import ProtocolError

GENESIS = "0" * 64
ALLOWED_FIELDS = frozenset({
    "type", "ts_utc", "request_id", "session_id", "tool", "class", "doc_id_hash", "decision", "decision_source", "result",
    "entities_returned", "bytes_out", "duration_ms", "client_pid", "reason", "count", "last_hash",
    # CCB-IPC/3 (Annex N-12): session life-cycle and frame-authentication metadata - counters and causes only, never payloads, tags or keys
    "code", "cause", "counter", "rx_counter", "tx_counter", "unanswered",
})  # fmt: skip
CHAIN_FIELDS = frozenset({"seq", "prev_hash", "hash"})
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_PRINTABLE = re.compile(r"[ -~]{0,128}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _hash(prev: str, record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k not in ("prev_hash", "hash")}
    return hashlib.sha256(prev.encode("ascii") + canonical_bytes(body)).hexdigest()


def _check_fields(record: dict[str, Any]) -> None:
    unknown = set(record) - ALLOWED_FIELDS - CHAIN_FIELDS
    if unknown or "ts_utc" not in record:
        raise ValueError("audit record fields are not on the metadata allow-list")
    for name, value in record.items():
        if name in CHAIN_FIELDS:
            continue
        if value is None or type(value) is bool:
            continue
        if type(value) is int:
            if not 0 <= value <= 2**53:
                raise ValueError("audit integer out of range")
        elif type(value) is str:
            if not _PRINTABLE.fullmatch(value):
                raise ValueError("audit string not printable ASCII <= 128")
        else:
            raise ValueError("audit values must be scalar")  # no nested content can be smuggled in
    if not _TS.fullmatch(record["ts_utc"]):
        raise ValueError("bad timestamp")


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    index: int | None = None  # 0-based index of the first bad record (or the length for a missing tail)
    reason: str = ""
    count: int = 0
    head: str = GENESIS


class AuditChain:
    """Append-only in-memory chain with an optional sink (e.g. a file writer) that may fail; a failing sink refuses the append."""

    def __init__(self, sink: Callable[[str], None] | None = None) -> None:
        self._sink = sink
        self.records: list[dict[str, Any]] = []
        self.head = GENESIS

    def append(self, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = dict(fields)
        _check_fields(record)
        record["seq"] = len(self.records) + 1
        record["prev_hash"] = self.head
        record["hash"] = _hash(self.head, record)
        line = canonical_bytes(record).decode("utf-8")
        if self._sink is not None:
            try:
                self._sink(line)
            except Exception:  # any sink failure refuses the operation (fail closed); details are never returned
                raise ProtocolError("E_AUDIT_UNAVAILABLE") from None
        self.records.append(record)
        self.head = record["hash"]
        return record

    def seal(self, ts_utc: str) -> dict[str, Any]:
        return self.append(type="seal", ts_utc=ts_utc, count=len(self.records), last_hash=self.head)

    def lines(self) -> list[str]:
        return [canonical_bytes(r).decode("utf-8") for r in self.records]


def verify_lines(lines: list[str], *, require_seal: bool = False, observed_heads: tuple[str, ...] = (), expected_head: str | None = None) -> VerifyResult:
    """Recompute the chain. Detects edits, deletions, insertions, reordering, non-canonical rewrites and (with a seal, an
    expected head or heads previously observed by the peer) truncation of the tail."""
    prev = GENESIS
    hashes: list[str] = []
    for index, line in enumerate(lines):
        try:
            record = decode_message(line.encode("utf-8"))
        except (ProtocolError, UnicodeEncodeError):
            return VerifyResult(False, index, "unparseable record", index, prev)
        if set(record) - ALLOWED_FIELDS - CHAIN_FIELDS or not CHAIN_FIELDS <= set(record):
            return VerifyResult(False, index, "unexpected or missing fields", index, prev)
        if record["seq"] != index + 1:
            return VerifyResult(False, index, "sequence gap, reorder or insertion", index, prev)
        if record["prev_hash"] != prev:
            return VerifyResult(False, index, "chain break (deleted, inserted or reordered record)", index, prev)
        if type(record["hash"]) is not str or not _HEX64.fullmatch(record["hash"]) or record["hash"] != _hash(prev, record):
            return VerifyResult(False, index, "record content modified", index, prev)
        if canonical_bytes(record).decode("utf-8") != line:
            return VerifyResult(False, index, "non-canonical encoding", index, prev)
        prev = record["hash"]
        hashes.append(prev)
    if require_seal:
        last = decode_message(lines[-1].encode("utf-8")) if lines else {}
        if last.get("type") != "seal" or last.get("count") != len(lines) - 1 or last.get("last_hash") != (hashes[-2] if len(hashes) > 1 else GENESIS):
            return VerifyResult(False, len(lines), "missing or invalid seal (truncated tail?)", len(lines), prev)
    if expected_head is not None and expected_head != prev:
        return VerifyResult(False, len(lines), "head differs from the anchored head (truncation or divergence)", len(lines), prev)
    missing = [h for h in observed_heads if h != GENESIS and h not in hashes]
    if missing:
        return VerifyResult(False, len(lines), "a head observed by the peer is absent (truncation or rewrite)", len(lines), prev)
    return VerifyResult(True, None, "", len(lines), prev)
