"""Named-pipe client and process lookups for Windows (PROTOCOL section 1). Standard library ``ctypes`` only.

The pipe is opened with SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, so the other end cannot impersonate this process, and with exactly
the access rights the connector's DACL grants (GENERIC_WRITE would also ask for FILE_CREATE_PIPE_INSTANCE, which it does not grant).
"""

from __future__ import annotations

import ctypes
import time
from ctypes import wintypes
from datetime import datetime, timezone

_ACCESS = 0x0012019B  # read + write + synchronize, without FILE_CREATE_PIPE_INSTANCE (0x4)
_OPEN_EXISTING = 3
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_ANONYMOUS = 0x00000000
_ERROR_PIPE_BUSY = 231
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_EPOCH_AS_FILETIME = 116_444_736_000_000_000
_INVALID_HANDLE = ctypes.c_void_p(-1).value

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
_k32.WaitNamedPipeW.restype = wintypes.BOOL
_k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
_k32.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.PeekNamedPipe.restype = wintypes.BOOL
_k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.ReadFile.restype = wintypes.BOOL
_k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.WriteFile.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_k32.GetExitCodeProcess.restype = wintypes.BOOL
_k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
_k32.GetProcessTimes.restype = wintypes.BOOL


class PipeUnavailable(OSError):
    """No pipe of that name could be opened."""


class PipeBusy(OSError):
    """The single pipe instance stayed occupied by another client."""


class Pipe:
    """One open client connection. All reads are preceded by a peek, so no call blocks waiting for the other end."""

    def __init__(self, handle: int) -> None:
        self._handle: int | None = handle

    @classmethod
    def connect_to(cls, leaf: str, wait_seconds: float = 3.0) -> Pipe:
        path = "\\\\.\\pipe\\" + leaf
        deadline = time.monotonic() + wait_seconds
        while True:
            handle = _k32.CreateFileW(path, _ACCESS, 0, None, _OPEN_EXISTING, _SECURITY_SQOS_PRESENT | _SECURITY_ANONYMOUS, None)
            if handle is not None and handle != _INVALID_HANDLE:
                return cls(handle)
            if ctypes.get_last_error() != _ERROR_PIPE_BUSY:
                raise PipeUnavailable("pipe cannot be opened")
            if time.monotonic() >= deadline:
                raise PipeBusy("pipe is busy")
            _k32.WaitNamedPipeW(path, 100)

    def server_pid(self) -> int | None:
        pid = wintypes.ULONG()
        if not _k32.GetNamedPipeServerProcessId(self._handle, ctypes.byref(pid)):
            return None
        return int(pid.value)

    def available(self) -> int | None:
        """Bytes that can be read now, or None once the other end is gone."""
        waiting = wintypes.DWORD()
        if not _k32.PeekNamedPipe(self._handle, None, 0, None, ctypes.byref(waiting), None):
            return None
        return int(waiting.value)

    def receive_some(self, size: int) -> bytes:
        buffer = ctypes.create_string_buffer(size)
        got = wintypes.DWORD()
        if not _k32.ReadFile(self._handle, buffer, size, ctypes.byref(got), None):
            raise PipeUnavailable("pipe read failed")
        return buffer.raw[: got.value]

    def send_all(self, data: bytes) -> None:
        view = data
        while view:
            done = wintypes.DWORD()
            if not _k32.WriteFile(self._handle, view, len(view), ctypes.byref(done), None) or done.value == 0:
                raise PipeUnavailable("pipe write failed")
            view = view[done.value :]

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            _k32.CloseHandle(handle)


def process_image(pid: int) -> str | None:
    """Full path of the executable of a running process, or None."""
    handle = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buffer = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if not _k32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return None
        return buffer.value
    finally:
        _k32.CloseHandle(handle)


def process_start_utc(pid: int) -> str | None:
    """Start time of a live process as ``YYYY-MM-DDTHH:MM:SSZ`` (the form stored in the discovery record), or None."""
    handle = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        code = wintypes.DWORD()
        if not _k32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
            return None
        created, exited, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not _k32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
        seconds = (ticks - _EPOCH_AS_FILETIME) // 10_000_000
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    finally:
        _k32.CloseHandle(handle)
