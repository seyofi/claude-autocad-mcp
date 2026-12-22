"""One read-only request to the AutoCAD connector: discover, authenticate, ask, shut the session down.

Every call is its own CCB-IPC/3 session. Nothing is cached between calls: the key is read from the discovery record each time, so
``CCB_DISABLE`` in AutoCAD takes effect immediately. The key is never logged, returned or included in an error.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from claude_cad_bridge.autocad_client import winpipe
from claude_cad_bridge.ipc_protocol.client import ClientSession
from claude_cad_bridge.ipc_protocol.errors import ProtocolError
from claude_cad_bridge.ipc_protocol.handshake import check_connection_info

# Where the plug-in publishes its discovery record, and the only programs that may answer as the connector.
# These are module constants on purpose: no environment variable, argument or MCP request can change them.
RUN_DIR = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "ClaudeCADBridge" / "run"
ALLOWED_CONNECTOR_IMAGES: tuple[str, ...] = (r"C:\Program Files\Autodesk\AutoCAD 2026\acad.exe",)

MAX_RECORD_BYTES = 4096
HANDSHAKE_WAIT_S = 6.0
DEADLINE_MS = 15_000
ANSWER_SLACK_S = 2.0
FAREWELL_WAIT_S = 2.0
PING_EVERY_S = 5.0


class ConnectorError(Exception):
    """A request that did not produce a result. ``code`` is one of the stable protocol error codes; nothing else is carried."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _discover() -> tuple[bytes, int, str]:
    path = RUN_DIR / "connection.json"
    try:
        raw = path.read_bytes()
    except OSError:
        raise ConnectorError("E_CONNECTOR_UNAVAILABLE") from None
    if len(raw) > MAX_RECORD_BYTES:
        raise ConnectorError("E_CONNECTOR_UNAVAILABLE")
    try:
        info = json.loads(raw)
        key = check_connection_info(info, winpipe.process_start_utc)
    except (ValueError, ProtocolError):
        raise ConnectorError("E_CONNECTOR_UNAVAILABLE") from None
    return key, info["pid"], info["pipe"]


class _Exchange:
    """Moves bytes between one open pipe and one ClientSession until a condition holds or time runs out."""

    def __init__(self, pipe: winpipe.Pipe, session: ClientSession) -> None:
        self.pipe = pipe
        self.session = session
        self._last_sent = time.monotonic()

    def send(self, data: bytes) -> None:
        if not data:
            return
        try:
            self.pipe.send_all(data)
        except winpipe.PipeUnavailable:
            self.session.write_failed()
            raise ConnectorError("E_CONNECTOR_UNAVAILABLE") from None
        self._last_sent = time.monotonic()

    def until(self, done: Callable[[list[tuple[Any, ...]]], Any], timeout: float) -> Any:
        deadline = time.monotonic() + timeout
        while True:
            waiting = self.pipe.available()
            if waiting is None:
                self.session.disconnect()
                raise ConnectorError(self.session.close_code or "E_CONNECTOR_UNAVAILABLE")
            if waiting:
                try:
                    out, events = self.session.receive(self.pipe.receive_some(min(waiting, 65_536)))
                except ProtocolError as err:
                    raise ConnectorError(err.code) from None
                except winpipe.PipeUnavailable:
                    raise ConnectorError("E_CONNECTOR_UNAVAILABLE") from None
                value = done(events)
                if out:
                    try:
                        self.send(out)
                    except ConnectorError:
                        if value is None:
                            raise
                if value is not None:
                    return value
                if self.session.closed:
                    raise ConnectorError(self.session.close_code or "E_CONNECTOR_UNAVAILABLE")
                continue
            self.session.tick()
            if self.session.closed:
                raise ConnectorError(self.session.close_code or "E_CONNECTOR_UNAVAILABLE")
            now = time.monotonic()
            if now > deadline:
                raise ConnectorError("E_TIMEOUT")
            if self.session.state == "READY" and self.session.tx_state == "OPEN" and now - self._last_sent >= PING_EVERY_S:
                self.send(self.session.ping()[1])
            time.sleep(0.005)


# The plug-in serves one connection at a time, so parallel tool calls from the host take turns here.
_ONE_AT_A_TIME = threading.Lock()
TURN_WAIT_S = 40.0


def call(tool: str, args: Mapping[str, Any], doc: str | None = None) -> dict[str, Any]:
    """Run one READ tool in AutoCAD and return ``{"result": ..., "truncated": bool, "next": str | None}``."""
    if not _ONE_AT_A_TIME.acquire(timeout=TURN_WAIT_S):
        raise ConnectorError("E_BUSY_CLIENT")
    try:
        return _call(tool, args, doc)
    finally:
        _ONE_AT_A_TIME.release()


def _call(tool: str, args: Mapping[str, Any], doc: str | None) -> dict[str, Any]:
    key, expected_pid, leaf = _discover()
    try:
        pipe = winpipe.Pipe.connect_to(leaf)
    except winpipe.PipeBusy:
        raise ConnectorError("E_BUSY_CLIENT") from None
    except winpipe.PipeUnavailable:
        raise ConnectorError("E_CONNECTOR_UNAVAILABLE") from None
    try:
        pid = pipe.server_pid()
        image = winpipe.process_image(pid) if pid is not None else None
        allowed = {path.casefold() for path in ALLOWED_CONNECTOR_IMAGES}
        if pid != expected_pid or image is None or image.casefold() not in allowed:
            raise ConnectorError("E_CONNECTOR_UNAVAILABLE")

        session = ClientSession(key, os.getpid(), time.monotonic, expected_connector_pid=expected_pid)
        link = _Exchange(pipe, session)
        link.send(session.start())
        link.until(lambda events: True if session.state == "READY" else None, HANDSHAKE_WAIT_S)

        request_id, frame = session.request(tool, "READ", dict(args), deadline_ms=DEADLINE_MS, doc=doc)
        link.send(frame)

        def answer(events: list[tuple[Any, ...]]) -> Any:
            for event in events:
                if event[0] == "response" and event[1] == request_id:
                    return event
            return None

        _, _, ok, message = link.until(answer, DEADLINE_MS / 1000 + ANSWER_SLACK_S)

        if not session.closed:
            try:  # a polite end; the answer is already authenticated, so a failure here changes nothing
                link.send(session.shutdown("exit"))
                link.until(lambda events: True if session.closed else None, FAREWELL_WAIT_S)
            except ConnectorError:
                pass

        if not ok:
            raise ConnectorError(message["error"]["code"])
        return {"result": message["result"], "truncated": message["truncated"], "next": message.get("next")}
    finally:
        pipe.close()
