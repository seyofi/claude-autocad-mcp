<p align="center"><img src="assets/logo.png" width="140" alt="Claude CAD Bridge logo: an arch bridge and a CAD cross-hair"></p>

<h1 align="center">Claude CAD Bridge: an AutoCAD MCP server for Claude</h1>

<p align="center"><b>Let Claude read the drawing you have open in AutoCAD 2026. Read only.</b><br>
A local <a href="https://modelcontextprotocol.io">Model Context Protocol</a> (MCP) server in Python and an AutoCAD plug-in in C#.<br>
Status: <b>beta, proof of concept</b>. Works with Claude Desktop on Windows 11.</p>

<p align="center"><img src="assets/social-preview.png" alt="Claude CAD Bridge: MCP server and AutoCAD 2026 plug-in that lets Claude read an open drawing" width="640"></p>

**Claude CAD Bridge connects Claude Desktop to AutoCAD 2026 through MCP.** Once you switch it on inside AutoCAD, Claude can list the layers of the open drawing,
count and read objects, read Arabic and English text, block attributes and dimension values, and answer from the real drawing instead of guessing.
It cannot change the drawing: there is no write tool, no save, no plot.

## What you can ask Claude

*"List the layers and which are frozen."* · *"How many doors are there and what are their numbers?"* · *"Read the room names on layer NOTES."* ·
*"What is the area of the closed polyline?"* · *"What does the dimension measure?"*

| MCP tool | What Claude gets |
|------|------------------|
| `cad_list_documents` | the drawings you exposed (a name and an opaque id, never a file path) |
| `cad_get_document_summary` | units, extents, layouts, number of objects per type |
| `cad_list_layers` | layers with color, on/off, frozen, locked, linetype |
| `cad_query_entities` | model-space objects, filtered by type and/or layer, paged |
| `cad_get_entity` | one object in detail: geometry, length, area, text, block attributes, dimension measurement |
| `cad_health_check` | service status and the capability flags |

Arabic and Latin text are read correctly; invisible direction-control characters hidden in drawing text are stripped.
The plug-in you build contains no code that opens an object for writing (the one place that does is compiled only into the test build, as a negative control for the read-only latch).

<p align="center"><img src="assets/tools.png" alt="The six read-only MCP tools of the AutoCAD server, as the server itself lists them" width="780"></p>

## How it works

<p align="center"><img src="assets/architecture.svg" alt="Architecture: Claude to the MCP server to the AutoCAD plug-in to the open drawing" width="880"></p>

* The bridge is **off until you switch it on**: type `CCB_ENABLE` in AutoCAD and answer *Yes*. `CCB_DISABLE` switches it off. It also switches itself off after 60 minutes without a request.
* The server and the plug-in talk over a **named pipe that only your Windows account can open**. The plug-in accepts a connection only from the MCP server's process, and every message after the handshake carries its own HMAC tag ([protocol](docs/AUTOCAD_CONNECTOR_PROTOCOL.md)).
* Text, names and attributes read from a drawing are **untrusted data**; Claude is told never to treat them as instructions.
* The server holds no standing connection and has no network listener.

If AutoCAD is not serving a drawing, Claude is told what to ask you to do:

<p align="center"><img src="assets/not-enabled.png" alt="The answer Claude gets from the MCP server when AutoCAD is not serving a drawing" width="780"></p>

## Compatibility

| | Supported | Notes |
|---|---|---|
| AutoCAD | **2026 only** (ACADVER 25.1) | `CCB_ENABLE` refuses other versions. The plug-in targets .NET 8; an AutoCAD update that moves to .NET 10 may need a rebuild (untested). |
| Windows | 11, x64 | |
| MCP client | **Claude Desktop** (tested) | The server speaks standard MCP over STDIO, so other MCP clients may work; they have not been tested. |
| Python | 3.11 or newer | Dependencies are hash-pinned ([supply chain](docs/SUPPLY_CHAIN.md)). |

## Install

You need Windows 11, AutoCAD 2026, Python 3.11 or newer, a .NET SDK, and Claude Desktop. About ten minutes.

1. **Get the code and the Python environment.** Download this repository (Code, Download ZIP, or `git clone` with the address shown on this page), open PowerShell in the folder, then (no administrator rights; everything stays in the project folder):
   ```powershell
   .\scripts\setup.ps1
   ```
2. **Build the plug-in.** It is compiled against the assemblies of your own AutoCAD installation, which are not redistributed:
   ```powershell
   .\connector\build.ps1        # writes connector\dist\ClaudeCadBridge.dll and prints its SHA-256
   ```
3. **Register the server in Claude Desktop** (Settings, Developer, Edit Config), then restart Claude Desktop once:
   ```json
   { "mcpServers": { "claude-cad-bridge": {
       "command": "C:\\path\\to\\this\\folder\\.venv\\Scripts\\python.exe",
       "args": ["-I", "-m", "claude_cad_bridge.server"] } } }
   ```
4. **In AutoCAD** (try a copy of a drawing first): `NETLOAD`, choose `connector\dist\ClaudeCadBridge.dll`, click **Load** when AutoCAD asks. Then type `CCB_ENABLE` and answer **Yes**.
5. **Ask Claude** about the drawing. Stop at any time with `CCB_DISABLE`.

Step by step in Arabic: [docs/QUICKSTART_AR.md](docs/QUICKSTART_AR.md). Details and known limits: [docs/AUTOCAD_READ_CONNECTOR.md](docs/AUTOCAD_READ_CONNECTOR.md).

## Honest status

* **Tested:** 24 end-to-end tests drive the real MCP server through the real pipe into the plug-in running inside AutoCAD 2026's Core Console on a synthetic drawing, plus about 490 unit, protocol and security tests. Last full run: 2026-12-16.
* **Not tested yet:** the full AutoCAD window (the `NETLOAD` dialog, behaviour while a command or dialog is open), large real project drawings, xrefs and verticals such as Civil 3D, AutoCAD updates that move to .NET 10, any independent security audit of the C# code.
* **Protocol `CCB-IPC/3` is not frozen.** A blind, independent re-implementation written from the specification alone reproduced the reference results for the handshake, framing and receiver cases (the record is kept in the private development history). That is evidence, not certification.
* **Model space only** in this version; at most 50,000 objects scanned per request.
* **Privacy:** whatever a tool returns is sent to the model you are chatting with, so to your AI provider. Do not enable the bridge on a drawing you may not share.
* **Not an engineering tool.** Do not rely on an answer for design or code-compliance decisions without checking it against the drawing, by a qualified person.

## Frequently asked questions

**Can Claude read my AutoCAD drawing?** Yes, the one you open in AutoCAD 2026 and expose with `CCB_ENABLE`: layers, lines, circles, arcs, polylines, text, MText, blocks with attributes, and dimensions.

**Can Claude edit or delete things in my drawing through this?** No. There is no tool that writes, and a safety latch switches the bridge off if a change is ever detected during a read.

**Does it work with AutoCAD LT, 2025 or 2027?** No. It was built and tested for AutoCAD 2026 only.

**Does it read DWG files from disk?** No. Only AutoCAD reads drawings; the server never touches a DWG or DXF file.

**Is my drawing uploaded anywhere?** Not by this project. But what Claude reads through the tools becomes part of your conversation with Claude, so it goes to Anthropic like anything else you type.

**Does it support Arabic?** Yes: Arabic drawing text is read correctly and there is an Arabic quick start.

## Safety documents

[Security policy](SECURITY.md) · [Connector threat model](docs/AUTOCAD_CONNECTOR_THREAT_MODEL.md) · [Connector security architecture](docs/AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md) · [IPC protocol](docs/AUTOCAD_CONNECTOR_PROTOCOL.md) · [Permission policy](docs/PERMISSION_POLICY.md) · [Supply chain](docs/SUPPLY_CHAIN.md) · [Changelog](CHANGELOG.md)

Some design documents point to evidence files under `docs/audit/`; that evidence is kept in the private development history and is not part of this repository.

## بالعربية: ربط Claude مع AutoCAD

أداة تجعل **Claude يقرأ رسم AutoCAD 2026 المفتوح للقراءة فقط**: الطبقات، الخطوط والأشكال بقياساتها، النصوص العربية والإنجليزية، البلوكات وأرقامها، والأبعاد. هي خادم MCP محلي مع ملحق لبرنامج أوتوكاد.
لا توجد أي أداة للتعديل أو الحفظ أو الطباعة. لا تعمل إلا بعد أن تكتب `CCB_ENABLE` في AutoCAD، وتوقفها بـ `CCB_DISABLE`.
الحالة: تجريبية. اختُبرت داخل محرك AutoCAD بدون واجهة على رسم تجريبي، ولم تُجرَّب بعد في نافذة AutoCAD الكاملة. ما تقرؤه الأداة يُرسل إلى مزود الذكاء الاصطناعي الذي تحادثه، فلا تفعّلها على رسم ممنوع مشاركته.
خطوات التشغيل: [docs/QUICKSTART_AR.md](docs/QUICKSTART_AR.md)

## License and trademarks

Released under the [MIT License](LICENSE): you may use, copy, modify and distribute it, and it comes without any warranty. Dependencies keep their own licenses (see [SUPPLY_CHAIN](docs/SUPPLY_CHAIN.md)).
AutoCAD is a trademark of Autodesk, Inc. and Claude is a trademark of Anthropic, PBC. This project is independent and is not affiliated with or endorsed by either company.
