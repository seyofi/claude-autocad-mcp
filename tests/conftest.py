"""Shared test helpers.

``StdioSession`` launches the server exactly as a host would (a child process
speaking newline-delimited JSON-RPC on stdin/stdout) and records every byte-line
the server writes to stdout and stderr separately, so protocol-purity of stdout
can be asserted.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
PACKAGE_DIR = SRC_DIR / "claude_cad_bridge"

# The production launch command (isolated mode, module entry point).
SERVER_COMMAND = [sys.executable, "-I", "-m", "claude_cad_bridge.server"]

LEGACY_PROTOCOL_VERSIONS = ["2025-03-26", "2025-06-18", "2025-11-25"]

# Handshake-era revisions listed by the MCP client bundled in Claude Desktop 6.28899.6.0
# (read from its app.asar, read-only). Its modern revision is 2026-07-28.
APP_CLIENT_LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05", "2024-10-07"]
MODERN_PROTOCOL_VERSION = "2026-07-28"
MODERN_ENVELOPE = {
    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL_VERSION,
    "io.modelcontextprotocol/clientInfo": {"name": "pytest-harness", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


class StdioSession:
    """A running server child process driven over raw JSON-RPC lines."""

    def __init__(
        self,
        command: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        *,
        minimal_env: bool = False,
    ) -> None:
        if minimal_env:
            # Emulates a GUI host (e.g. Claude Desktop) that spawns servers with a near-empty environment.
            env = {key: os.environ[key] for key in ("SystemRoot", "SystemDrive", "ComSpec") if key in os.environ}
        else:
            env = dict(os.environ)
        env.update(extra_env or {})
        self.proc = subprocess.Popen(
            command or SERVER_COMMAND,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(PROJECT_ROOT),
            env=env,
        )
        self.stdout_lines: list[bytes] = []
        self.stderr_lines: list[bytes] = []
        self._out_q: queue.Queue[bytes] = queue.Queue()
        self._next_id = 1
        self._threads = [
            threading.Thread(target=self._pump, args=(self.proc.stdout, self.stdout_lines, self._out_q), daemon=True),
            threading.Thread(target=self._pump, args=(self.proc.stderr, self.stderr_lines, None), daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    @staticmethod
    def _pump(stream: Any, sink: list[bytes], q: queue.Queue[bytes] | None) -> None:
        for line in iter(stream.readline, b""):
            sink.append(line)
            if q is not None:
                q.put(line)

    # -- sending ---------------------------------------------------------------
    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message: dict[str, Any]) -> None:
        self.send_raw(json.dumps(message).encode("utf-8") + b"\n")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)

    # -- receiving -------------------------------------------------------------
    def recv(self, timeout: float = 20.0) -> dict[str, Any]:
        line = self._out_q.get(timeout=timeout)
        parsed = json.loads(line.decode("utf-8"))
        assert isinstance(parsed, dict), f"stdout line is not a JSON object: {line!r}"
        return parsed

    def recv_none(self, timeout: float = 1.0) -> bool:
        """True if no message arrives within ``timeout`` seconds."""
        try:
            self._out_q.get(timeout=timeout)
        except queue.Empty:
            return True
        return False

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 20.0) -> dict[str, Any]:
        request_id = self._next_id
        self._next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        response = self.recv(timeout)
        assert response.get("id") == request_id, f"unexpected response {response!r} for request {request_id}"
        return response

    def request_collecting(
        self, method: str, params: dict[str, Any] | None = None, timeout: float = 20.0
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Send a request; return (its response, any other messages that arrived before it)."""
        request_id = self._next_id
        self._next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        extras: list[dict[str, Any]] = []
        while True:
            reply = self.recv(timeout)
            if reply.get("id") == request_id:
                return reply, extras
            extras.append(reply)

    def initialize(self, protocol_version: str = "2025-06-18") -> dict[str, Any]:
        response = self.request(
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "pytest-harness", "version": "0"},
            },
        )
        assert "result" in response, response
        self.notify("notifications/initialized")
        return response

    def call_tool(self, name: str, arguments: Any = None, *, omit_arguments: bool = False) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name}
        if not omit_arguments:
            params["arguments"] = {} if arguments is None else arguments
        return self.request("tools/call", params)

    # -- lifecycle -------------------------------------------------------------
    def close(self, timeout: float = 15.0) -> int:
        """Close stdin (the standard MCP shutdown signal) and return the exit code."""
        if self.proc.stdin and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
            raise
        for thread in self._threads:
            thread.join(timeout=5)
        return code

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    @property
    def stderr_text(self) -> str:
        return b"".join(self.stderr_lines).decode("utf-8", errors="replace")

    @property
    def stdout_text(self) -> str:
        return b"".join(self.stdout_lines).decode("utf-8", errors="replace")


def assert_stdout_is_protocol_only(lines: list[bytes]) -> None:
    """Every stdout line must be a single JSON-RPC 2.0 message - nothing else."""
    for raw in lines:
        text = raw.decode("utf-8").rstrip("\r\n")
        assert text, "blank line on stdout"
        message = json.loads(text)
        assert isinstance(message, dict) and message.get("jsonrpc") == "2.0", f"not a JSON-RPC message: {text[:200]}"
        is_response = "id" in message and ("result" in message or "error" in message)
        is_notification = "method" in message and "id" not in message
        is_request = "method" in message and "id" in message
        assert is_response or is_notification or is_request, f"unclassifiable JSON-RPC message: {text[:200]}"


@pytest.fixture
def session():
    """A fresh server process; always cleaned up."""
    s = StdioSession()
    try:
        yield s
    finally:
        s.kill()


@pytest.fixture
def make_session():
    """Factory for sessions with custom command/env; all are cleaned up."""
    created: list[StdioSession] = []

    def factory(
        command: list[str] | None = None, extra_env: dict[str, str] | None = None, *, minimal_env: bool = False
    ) -> StdioSession:
        s = StdioSession(command, extra_env, minimal_env=minimal_env)
        created.append(s)
        return s

    try:
        yield factory
    finally:
        for s in created:
            s.kill()
