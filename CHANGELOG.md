# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).
Earlier work (the design of the protocol, its review and the first proof of concept) was done in a private repository; its detailed history is not published.

## [0.1.0-beta] - 2026-12-22

First public release. **Beta.**

### What it is

A local MCP server (Python) and an AutoCAD 2026 plug-in (C#, .NET 8) that let Claude read the drawing open in AutoCAD. Read only.

### Added

- Plug-in commands `CCB_ENABLE`, `CCB_STATUS`, `CCB_DISABLE`. Nothing listens until `CCB_ENABLE` is answered with Yes; `CCB_DISABLE`, 60 minutes without a request, or a change detected during a read switch the bridge off.
- Six read-only MCP tools: `cad_list_documents`, `cad_get_document_summary`, `cad_list_layers`, `cad_query_entities`, `cad_get_entity`, `cad_health_check`.
- `CCB-IPC/3`: a named pipe that only the current Windows user can open, mutual authentication, and an HMAC tag on every message after the handshake ([specification](docs/AUTOCAD_CONNECTOR_PROTOCOL.md)).
- Drawing text is length-capped, stripped of control, bidirectional and zero-width characters, and marked as untrusted content.
- Hash-chained audit trail without drawing content or keys; hash-pinned Python dependencies.
- Arabic quick start ([docs/QUICKSTART_AR.md](docs/QUICKSTART_AR.md)).

### Tested

- 24 end-to-end tests: the real MCP server, the real pipe and the plug-in running in AutoCAD 2026's Core Console, on a synthetic drawing (lines, circle, arc, closed polyline, Latin and Arabic text, MText, a block with an attribute, a dimension; paging; parallel calls; refused clients; a deliberate modification during a read). The drawing file was byte-identical afterwards. Last full run: 2026-12-16.
- About 490 unit, protocol and security tests.

### Not tested yet

- The full AutoCAD window (`acad.exe`) and behaviour while a command or dialog is open.
- Large or damaged real-project drawings, xrefs, Civil 3D and other verticals, custom objects.
- AutoCAD updates that move to .NET 10 (the plug-in may need a rebuild).
- No independent review of the C# code. The protocol `CCB-IPC/3` is not frozen.

### Limits

- AutoCAD 2026 only (ACADVER 25.1). Model space only. At most 50,000 objects scanned per request, 200 rows per page.
- Released under the MIT License (the `LICENSE` file was added minutes after the first push, and this release's tag was moved to include it).
