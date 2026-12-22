"""Stable protocol error codes with FIXED messages (never echo input, paths or content)."""
from __future__ import annotations

MESSAGES: dict[str, str] = {
    "E_BAD_FRAME": "Malformed or timed-out frame.",
    "E_FRAME_TOO_LARGE": "Frame exceeds the size limit.",
    "E_BAD_JSON": "Payload is not acceptable JSON.",
    "E_SCHEMA": "Message does not match its schema.",
    "E_VERSION_UNSUPPORTED": "No common protocol version.",
    "E_AUTH": "Authentication failed.",
    "E_AUTH_THROTTLED": "Too many authentication failures.",
    "E_CLIENT_REJECTED": "Peer identity check failed.",
    "E_BUSY": "A request is already in progress.",
    "E_BUSY_CLIENT": "Another client is connected.",
    "E_TIMEOUT": "Deadline exceeded.",
    "E_CANCELLED": "Request cancelled.",
    "E_REPLAY": "Repeated request identifier.",
    "E_SEQ": "Sequence number out of order.",
    "E_CLASS_FORBIDDEN": "Operation class is not permitted.",
    "E_CLASS_MISMATCH": "Declared class does not match the tool.",
    "E_UNKNOWN_TOOL": "Unknown tool.",
    "E_DOC_NOT_FOUND": "Unknown document.",
    "E_DOC_CLOSED": "Document is closed.",
    "E_DOC_CHANGED": "Document changed.",
    "E_LIMIT": "Resource limit reached.",
    "E_UNEXPECTED_MODIFICATION": "Unexpected modification detected; connector disabled.",
    "E_AUDIT_UNAVAILABLE": "Audit trail unavailable; operation refused.",
    "E_TARGET_MISMATCH": "Build target does not match the host.",
    "E_PIPE_SQUATTED": "Endpoint already taken.",
    "E_CONNECTOR_DISABLED": "Connector is disabled.",
    "E_SHUTDOWN": "Connector is shutting down.",
    "E_INTERNAL": "Internal error.",
    "E_CONNECTOR_UNAVAILABLE": "Connector unavailable.",
    "E_FRAME_AUTH": "Frame authentication failed.",
}

# Errors after which the connection is closed (E_SCHEMA is fatal only before authentication; E_LIMIT only when raised
# by the session itself for the replay-set cap or for a non-shutdown frame at the reserved counter, via ProtocolError(fatal=True)).
# CCB-IPC/3: after a fatal error NOTHING is sent (no error frame, no shutdown); E_FRAME_AUTH is audit-only and never on the wire.
CONNECTION_FATAL = frozenset({
    "E_BAD_FRAME", "E_FRAME_TOO_LARGE", "E_BAD_JSON", "E_VERSION_UNSUPPORTED", "E_AUTH", "E_AUTH_THROTTLED",
    "E_CLIENT_REJECTED", "E_SEQ", "E_UNEXPECTED_MODIFICATION", "E_SHUTDOWN", "E_FRAME_AUTH",
})  # fmt: skip


class ProtocolError(Exception):
    """Raised for every protocol violation; carries only a stable code (and an optional retry hint)."""

    def __init__(self, code: str, *, retry_after_ms: int | None = None, fatal: bool | None = None) -> None:
        if code not in MESSAGES:
            raise ValueError("unknown protocol error code")
        super().__init__(code)
        self.code = code
        self.retry_after_ms = retry_after_ms
        self.fatal = (code in CONNECTION_FATAL) if fatal is None else fatal

    @property
    def message(self) -> str:
        return MESSAGES[self.code]
