# Read-only AutoCAD 2026 connector

Status on 2026-12-16: implemented and tested against AutoCAD 2026 Core Console. Not yet run in the full AutoCAD window; see "Not verified".

## Parts

```
Claude  --MCP/stdio-->  claude_cad_bridge.server      Python; six read-only tools
                          autocad_client/             discovery record, named-pipe client
                          ipc_protocol/               CCB-IPC/3 client session (no I/O)
                                |
                                |  \\.\pipe\ccb-v3-<random>   current user only, authenticated frames
                                v
AutoCAD 2026            connector/  ClaudeCadBridge.dll   C#, .NET 8
                          PipeHost.cs   listener, key, discovery record, idle switch-off
                          Session.cs    CCB-IPC/3 connector session, audit trail
                          Reads.cs      the five READ tools, on AutoCAD's main thread
                          Plugin.cs     CCB_ENABLE, CCB_STATUS, CCB_DISABLE
```

## Lifecycle

1. `NETLOAD` loads the plug-in. Nothing listens.
2. `CCB_ENABLE` shows what will be readable and that it is sent to the AI provider, then asks Yes/No (default No). On Yes it creates a fresh
   32-byte key, the pipe and `%LOCALAPPDATA%\ClaudeCADBridge\run\connection.json` (current-user ACL), and exposes the active drawing.
   Running it again in another drawing exposes that drawing too.
3. Each tool call opens one session: discovery, check that the pipe server is `acad.exe` with the recorded pid, mutual authentication, one
   request, shutdown.
4. `CCB_DISABLE`, 60 minutes without a request, or a detected modification during a read removes the key, the record and the listener.

## Read-only, how

- The plug-in has no handler that writes. Unknown tool names are refused.
- Every read takes a read document lock, opens objects `ForRead`, and aborts its transaction.
- A latch on `ObjectModified`, `ObjectAppended` and `ObjectErased` turns any change seen during a read into `E_UNEXPECTED_MODIFICATION`,
  discards the answer and switches the bridge off.
- Strings from the drawing are length-capped, stripped of control, bidi and zero-width characters, and marked `untrusted_content`.
- Audit trail: `%LOCALAPPDATA%\ClaudeCADBridge\audit\*.jsonl`, hash-chained, without drawing content or keys.

## Build

Needs AutoCAD 2026, the .NET 8 desktop runtime and any .NET SDK (for the compiler). Downloads nothing.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File connector\build.ps1
```

Output: `connector\dist\ClaudeCadBridge.dll` (ignored by git).

## Test

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider
```

End to end with AutoCAD (opt-in, about 15 seconds; draws its own drawing in a temporary folder and opens nothing else):

```powershell
$env:CCB_E2E = '1'; .\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider tests\test_autocad_e2e.py
```

## Verified by the end-to-end tests

Real MCP server process, real named pipe, the plug-in loaded in AutoCAD 2026 Core Console: all five tools on lines, circle, arc, closed
polyline, Latin and Arabic text, MText, a block with an attribute and a dimension; paging; parallel calls; a drawing id that was never
exposed; a client that is not the MCP server; an unknown tool; a deliberate modification during a read; `CCB_ENABLE` answered No, Enter and
Yes, and `CCB_DISABLE`; the drawing file byte-identical afterwards.

## Not verified

- **The full AutoCAD window (`acad.exe`).** Core Console has no user interface. The production dispatcher (`Control.BeginInvoke`) was exercised
  with a message loop pumped by the test, not by AutoCAD's own loop; behaviour while a command or dialog is open was not exercised.
- Large or damaged real-project drawings, xrefs, verticals (Civil 3D, Architecture) and custom objects.
- No independent review of the C# code. `CCB-IPC/3` is not frozen (a blind Python implementation matched the sealed results; the record is kept in the private development history, and it says nothing about the C# code).
- The peer check on the client's command line is a heuristic. Another program running as the same Windows user is outside the boundary.

## Limits of this version

- Model space only. Objects inside block definitions and paper space are not listed.
- At most 50,000 objects scanned per request, 200 rows per page, 500 vertices and 200 attributes per object.
- One AutoCAD instance at a time (one discovery record).
- AutoCAD 2026 only (ACADVER 25.1); `CCB_ENABLE` refuses other versions.
