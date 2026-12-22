"""Transcript-bound handshake proofs and the per-direction session key schedule (CCB-IPC/3), version negotiation, authentication
throttling, back-off and discovery-record checks.

Amendment KG-1 (docs/G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md, owner decisions D1-D4): both proofs cover a hash of the canonical
``hello`` and of the canonical ``hello_ack`` WITHOUT its ``proof_s``, so changing any negotiated parameter invalidates them.
Per-message authentication (docs/G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md, Annex N-5): after the handshake both ends derive
one 32-byte key per direction from the long-lived key K and the session transcript; K itself never MACs a frame.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import struct
from collections.abc import Callable, Iterable
from typing import Any

from .canonical import b64u_decode, canonical_bytes
from .errors import ProtocolError

LABEL_TRANSCRIPT = b"CCB3-TRANSCRIPT\x00"
LABEL_S = b"CCB3-S\x00"
LABEL_C = b"CCB3-C\x00"
LABEL_OK = b"CCB3-OK\x00"
LABEL_SESSION = b"CCB3-SESSION\x00"
LABEL_KEY_C2S = b"CCB3-KEY-C2S\x00"
LABEL_KEY_S2C = b"CCB3-KEY-S2C\x00"
KEY_LEN = 32
SUPPORTED_VERSIONS = (3,)  # versions 1 (unbound proofs) and 2 (untagged frames) are withdrawn: never offered, accepted or fallen back to
FAIL_LIMIT = 3
FAIL_WINDOW_S = 60.0
LOCKOUT_S = 60.0


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def transcript_hash(hello: dict[str, Any], hello_ack: dict[str, Any]) -> bytes:
    """T = SHA-256("CCB3-TRANSCRIPT" 00 | u32(len(H)) | H | u32(len(A)) | A); H = canon(hello), A = canon(hello_ack minus proof_s).

    Both arguments are the VALIDATED objects (never wire bytes). ``proof_s`` is the only excluded member: it is computed from A.
    """
    h = canonical_bytes(hello)
    a = canonical_bytes({key: value for key, value in hello_ack.items() if key != "proof_s"})
    return hashlib.sha256(LABEL_TRANSCRIPT + _u32(len(h)) + h + _u32(len(a)) + a).digest()


def proof_s(key: bytes, transcript: bytes, pid_connector: int, pid_client: int) -> bytes:
    return hmac.new(key, LABEL_S + transcript + _u32(pid_connector) + _u32(pid_client), hashlib.sha256).digest()


def proof_c(key: bytes, transcript: bytes, proof_s_bytes: bytes, pid_client: int, pid_connector: int) -> bytes:
    return hmac.new(key, LABEL_C + transcript + proof_s_bytes + _u32(pid_client) + _u32(pid_connector), hashlib.sha256).digest()


def ok_proof(key: bytes, transcript: bytes, proof_s_bytes: bytes, proof_c_bytes: bytes) -> bytes:
    """Key confirmation (AM-5): proves to the client that the connector accepted exactly this client proof."""
    return hmac.new(key, LABEL_OK + transcript + proof_s_bytes + proof_c_bytes, hashlib.sha256).digest()


def session_keys(key: bytes, transcript: bytes, proof_s_bytes: bytes, proof_c_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """N-5: (session_secret, K_c2s, K_s2c). ``K`` is used for ``session_secret`` only; the direction keys come from the secret.

    session_secret = HMAC(K, "CCB3-SESSION" 00 | T | proof_s | proof_c);  K_dir = HMAC(session_secret, label_dir | 0x01).
    """
    secret = hmac.new(key, LABEL_SESSION + transcript + proof_s_bytes + proof_c_bytes, hashlib.sha256).digest()
    k_c2s = hmac.new(secret, LABEL_KEY_C2S + b"\x01", hashlib.sha256).digest()
    k_s2c = hmac.new(secret, LABEL_KEY_S2C + b"\x01", hashlib.sha256).digest()
    return secret, k_c2s, k_s2c


def key_is_sane(raw: object) -> bool:
    """K-2 sanity filter (NOT an entropy test): exactly 32 bytes and not a constant byte pattern (all bytes equal)."""
    return type(raw) is bytes and len(raw) == KEY_LEN and len(set(raw)) > 1


def generate_key(rng: Callable[[int], bytes] = secrets.token_bytes) -> bytes:
    """K-1: a fresh 32-byte key from the operating-system CSPRNG, once per enable. It is never derived from a password, time, pid or file.
    If the generator fails or returns an unusable value the enable fails closed (``E_INTERNAL``): there is no fallback source."""
    try:
        raw = rng(KEY_LEN)
    except Exception:
        raise ProtocolError("E_INTERNAL") from None
    if not key_is_sane(raw):
        raise ProtocolError("E_INTERNAL")
    return raw


def proofs_equal(expected: bytes, received_b64u: str) -> bool:
    """Constant-time comparison of a received proof; a malformed proof simply compares unequal."""
    try:
        received = b64u_decode(received_b64u, 32)
    except ProtocolError:
        received = b"\x00" * 32
        hmac.compare_digest(expected, received)
        return False
    return hmac.compare_digest(expected, received)


def select_version(offered: Iterable[int], supported: Iterable[int] = SUPPORTED_VERSIONS) -> int:
    common = set(offered) & set(supported)
    if not common:
        raise ProtocolError("E_VERSION_UNSUPPORTED")
    return max(common)


class AuthThrottle:
    """>= 3 failures within 60 s lock authentication for 60 s (the 4th attempt gets E_AUTH_THROTTLED)."""

    def __init__(self) -> None:
        self._failures: list[float] = []
        self._locked_until = 0.0

    def check(self, now: float) -> None:
        if now < self._locked_until:
            raise ProtocolError("E_AUTH_THROTTLED")

    def record_failure(self, now: float) -> None:
        self._failures = [t for t in self._failures if now - t <= FAIL_WINDOW_S] + [now]
        if len(self._failures) >= FAIL_LIMIT:
            self._locked_until = now + LOCKOUT_S
            self._failures = []


def backoff_delay(attempt: int, unit_random: float) -> float:
    """1, 2, 4 ... capped at 60 s, +/-20 % jitter; ``unit_random`` in [0, 1) is injected for determinism."""
    base = float(min(60, 2 ** max(0, attempt)))
    return base * (1.0 + (2.0 * unit_random - 1.0) * 0.2)


_PIPE_LEAF = re.compile(r"ccb-v3-[0-9a-f]{16}")


def check_connection_info(info: dict[str, Any], process_start_lookup: Callable[[int], str | None]) -> bytes:
    """Decide whether a discovery record is usable; returns the 32-byte key.

    ``process_start_lookup(pid)`` is injected (returns the process start time string or None if the pid is not alive).
    A dead pid or a different start time means a stale file left by a crash (PROTOCOL section 1).
    """
    expected = {"build", "key_b64u", "pid", "pipe", "started_utc", "v"}
    if type(info) is not dict or set(info) != expected:
        raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
    pid, started, pipe = info["pid"], info["started_utc"], info["pipe"]
    if type(pid) is not int or type(started) is not str or type(pipe) is not str or type(info["v"]) is not int or info["v"] != 3 or not _PIPE_LEAF.fullmatch(pipe):
        raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
    if process_start_lookup(pid) != started:
        raise ProtocolError("E_CONNECTOR_UNAVAILABLE")
    try:
        key = b64u_decode(info["key_b64u"], KEY_LEN)
    except ProtocolError:
        raise ProtocolError("E_CONNECTOR_UNAVAILABLE") from None
    if not key_is_sane(key):
        raise ProtocolError("E_CONNECTOR_UNAVAILABLE")  # K-2: a constant pattern is a defect or an attack, never a key
    return key
