# AutoCAD read-only connector — security architecture (DESIGN ONLY)

**Mission 3 · 2026-11-30 · status of this document: DESIGN, not implemented.** Companion documents: [Threat model](AUTOCAD_CONNECTOR_THREAT_MODEL.md) · [Protocol](AUTOCAD_CONNECTOR_PROTOCOL.md) · [Acceptance](AUTOCAD_READ_ONLY_ACCEPTANCE.md) · [Rollback](ROLLBACK_AND_RECOVERY.md).

> **Nothing in this document is built, installed or enabled.** `AUTOCAD_CONNECTED`, `DRAWING_ACCESS_ENABLED` and `DRAWING_WRITE_ACCESS_ENABLED` remain `False`; the MCP registry still holds exactly one tool (`cad_health_check`); AutoCAD was not launched or touched; no DWG/DXF was read, created or opened. "Verified" below means *observed on this machine or in a vendor document I read*; everything else is labelled **inferred**, **assumed** or **unknown**.

## 1. Design principles (the system must stay safe when the AI agent is mistaken, manipulated or compromised)

1. **Authority lives where the agent cannot write.** Enabling the connector, raising its class ceiling and approving any change are decided by a *human action inside AutoCAD* (runtime state), never by a file, a tool argument, a prompt or a chat statement.
2. **Last-hop enforcement.** The connector enforces its own class ceiling and limits regardless of what the MCP server or host did. The MCP server enforces its own allow-list regardless of what the host did. Each layer assumes the one before it is compromised.
3. **Thin plug-in, fat server.** The in-process component is the only one that can crash AutoCAD, so it is kept minimal (parse → allow-list → read → bound → serialise). Filtering, aggregation, formatting and policy live in the out-of-process Python server.
4. **Default off, default deny, fail closed.** Every AutoCAD start begins disconnected; any malformed, unknown, oversized, late or unauthenticated input is refused with a stable error code, never "best effort".
5. **READ-only first, and *provably* so.** Mutating APIs are banned at build time, transactions are never committed, and a read-only-violation latch disables the connector on any unexplained database change.
6. **Evidence over claims.** Each control maps to a threat and to an acceptance test (§6); every host-behaviour statement carries an evidence label (§5).

## 2. Overview and trust boundaries

```mermaid
flowchart LR
  subgraph HOST["LLM host (Claude Desktop Chat / Cowork / Claude Code) — semi-trusted, steerable by untrusted text"]
    LLM["LLM agent"]
    UI["host approval UI / hooks (defense-in-depth only)"]
  end
  subgraph SRV["MCP server: python.exe (project .venv) — existing POC-01 process"]
    REG["tool registry, allow-list, schema validation"]
    SAN["result sanitiser / bounder"]
    SAUD["server audit (metadata only)"]
  end
  subgraph CAD["acad.exe 2026.1.1 (same user) — in-process connector (.NET 8)"]
    PIPE["pipe server (background threads: frame parse only)"]
    DISP["dispatcher on AutoCAD main thread"]
    API["read-only AutoCAD API adapter (banned-API gated)"]
    CAUD["connector audit (hash chain)"]
    APPR["approval UI (future PROPOSE/COMMIT) — human only"]
  end
  HUMAN(["Human operator"])
  LLM -- "MCP / STDIO (TB-2)" --> REG
  UI -. "may prompt (not relied upon)" .- LLM
  REG --> SAN
  SAN -- "named pipe, authenticated, framed (TB-3)" --> PIPE
  PIPE --> DISP --> API
  API -- "ForRead + Abort only (TB-4)" --> DB[("open drawing database (TB-5)")]
  HUMAN -- "CCB_ENABLE / approve (TB-6)" --> APPR
  HUMAN -- "CCB_ENABLE" --> PIPE
  PIPE --> CAUD
  REG --> SAUD
```

| ID | Boundary | Who is on each side | Principal control |
|----|----------|--------------------|-------------------|
| TB-1 | Content → LLM | drawing text, layer/block names, attributes, tool results vs the model | everything returned is *data*: typed fields, escaped/stripped text, `untrusted_content` marker (CTL-15) |
| TB-2 | Host ↔ MCP server | Claude host vs `python.exe -I -m claude_cad_bridge.server` | allow-list registry, closed schemas, `requiresUserInteraction` on non-read-only tools (existing, CTL-02/24) |
| TB-3 | MCP server ↔ connector | two same-user processes | named-pipe DACL + peer checks + HMAC handshake + strict framing (CTL-09…14) |
| TB-4 | Connector ↔ AutoCAD API | plug-in code vs the drawing database | banned APIs, ForRead, always Abort, DBMOD/VersionGuid latch (CTL-03/04/17) |
| TB-5 | Session ↔ files on disk | live database vs DWG files | v1 never opens, saves or writes files (CTL-03) |
| TB-6 | Human ↔ machine | the only party whose consent counts | inputs only from AutoCAD's own UI, never from the pipe (CTL-07/22/23) |

## 3. Official sources consulted (fetched 2026-11-30; nothing assumed from memory unless labelled)

| # | Source | Used for | Evidence |
|---|--------|----------|----------|
| S1 | Autodesk, *Lock and Unlock a Document (.NET)*, `help.autodesk.com/cloudhelp/2026/ENU/OARX-DevGuide-Managed/files/GUID-A2CD7540-69C5-4085-BCE8-2A8ACE16BFDD.htm` | modeless/other-document code must lock; `LockDocument()` returns a `DocumentLock` released by `Dispose`; no lock needed inside a normal (non-Session) command | **documented** |
| S2 | Autodesk, *About Managed .NET Compatibility* (2026), `…/2026/ENU/AutoCAD-Customization/files/GUID-A6C680F2-DE2E-418A-A182-E4884073338A.htm` | **AutoCAD 2026 through Update 1.1 → .NET 8.0; Update 1.2 and later → .NET 10.0** (release 25.1); SECURELOAD/TRUSTEDPATHS secure-mode requirement | **documented** |
| S3 | Autodesk, *SECURELOAD (System Variable)* (2026), `…/2026/ENU/AutoCAD-LT/files/GUID-541566C6-2738-49DD-87C3-C1490E924A02.htm` | values 0/1/2; **.NET assemblies are affected**; with PROJECTAWARE=1 it is read-only and 2 | **documented** |
| S4 | Autodesk, *About Installing and Uninstalling Plug-In Applications* (2023 help), `…/2023/ENU/AutoCAD-Customization/files/GUID-5E50A846-C80B-4FFD-8DD3-C20B22098008.htm` | `.bundle`/`PackageContents.xml`, ApplicationPlugins folders; `%PROGRAMFILES%` location trusted without signature check, other folders must be trusted and should be signed; APPAUTOLOAD | **documented** (2023 page; AutoCAD 2026 behaviour not separately re-read — **assumed unchanged**) |
| S5 | Autodesk, *Security Requirements for Your Applications* (2021 ObjectARX doc), `…/2021/ENU/OARX-IOP/files/GUID-332144C1-3562-493F-B361-9D1A21AF540E.htm` | installer should add TRUSTEDPATHS; per-user registry location | **documented** (older release) |
| S6 | Autodesk Developer Blog, *Understanding command execution context* (2013, Japanese), `blog.autodesk.io/understandin-command-context-on-autocad/` | document vs application execution context; `CommandFlags.Session`; `DocumentManager.ExecuteInApplicationContext`; **writing from application context requires an explicit document lock or eLockViolation occurs**; COM API hides locking | **documented** (Autodesk-authored blog, secondary) |
| S7 | Autodesk Developer Blog, *Porting add-ins to AutoCAD 2025 / .NET 8* (2024, Japanese), `blog.autodesk.io/autocad-2025-dotnet8-migration/` | `net8.0-windows` SDK-style project; references `AcDbMgd`, `AcMgd`, `AcCoreMgd`; NuGet `AutoCAD.NET`; `Thread.Abort`/`BinaryFormatter` not available | **documented** (secondary) |
| S8 | Microsoft, *CreateNamedPipe*, `learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea` | `FILE_FLAG_FIRST_PIPE_INSTANCE` (second creator gets ERROR_ACCESS_DENIED), `PIPE_REJECT_REMOTE_CLIENTS`, `nMaxInstances`, default timeout | **documented** |
| S9 | Microsoft, *Named Pipe Security and Access Rights*, `…/win32/ipc/named-pipe-security-and-access-rights` | NULL descriptor ⇒ default DACL grants **read to Everyone and Anonymous**; use explicit DACL; use the logon SID to exclude remote / other-session users | **documented** |
| S10 | Microsoft, *Impersonating a Named Pipe Client*, `…/win32/ipc/impersonating-a-named-pipe-client` | server can assume the client's token (`ImpersonateNamedPipeClient`); client controls level with `SECURITY_SQOS_PRESENT` → clients should refuse impersonation | **documented** |
| S11 | Microsoft, *PipeOptions Enum*, `learn.microsoft.com/en-us/dotnet/api/system.io.pipes.pipeoptions` | `CurrentUserOnly` ("verifies both the user account and elevation level" on Windows), `FirstPipeInstance`, `Asynchronous` | **documented** |
| S12 | Microsoft, *AF_UNIX comes to Windows*, `devblogs.microsoft.com/commandline/af_unix-comes-to-windows/` | Unix sockets are secured by file permissions; **no ancillary data / `SCM_CREDENTIALS` support** ⇒ no kernel peer identity | **documented** |
| S13 | Microsoft, *UserConsentVerifier Class*, `learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier` | Windows Hello / PIN consent; desktop apps use `UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, message)` | **documented**; feasibility *inside acad.exe* **unknown** (RS-05) |
| S14 | Anthropic, Claude Code docs `code.claude.com/docs/en/{permissions,permission-modes,hooks,settings,mcp}` (copies fetched earlier in this engagement) | `_meta["anthropic/requiresUserInteraction"]` must be the JSON boolean `true` (anything else is ignored); prompts even when a hook returns `allow`; v2.1.292+ | **documented for Claude Code only** |
| S15 | The installed binaries (read-only scans, §5): Claude Desktop 6.28899.6.0 `app.asar` + `ion-dist.asar`; Claude Code CLI 2.1.330 `claude.exe` | whether the *Desktop host* contains handling of the key | **inferred from static code reading** — not runtime behaviour |

**Not established by any source I read (explicit gaps → §9 research items):** the full `DocumentLockMode` enumeration and whether a shared/read lock exists and is appropriate for read-only access; `Database.FingerprintGuid`/`VersionGuid`/`DBMOD` exact semantics; that API calls must be made on the main thread (Autodesk guidance widely states it; **not in the pages I fetched** — treated as a hard design constraint, i.e. the conservative reading); `Application.Idle` firing rules; behaviour of the 2026 bundle loader with .NET 8 assemblies on Update 1.1.

## 4. Architecture decisions

Each decision lists **Decision · Rationale · Alternatives rejected · Trade-offs · Failure behaviour**.

### AD-01 Three components; authority at the end of the chain
* **Decision.** LLM host → MCP server (existing Python process, STDIO) → connector (new, in-process in `acad.exe`). The connector alone talks to AutoCAD. The server never gets a handle, path or API object, only bounded JSON.
* **Rationale.** The server already exists, is hash-pinned and tested; keeping it as the only thing the host can reach preserves the audited registry/allow-list. Putting the final authority (class ceiling, enablement, approvals) in the connector means a compromised server or host cannot widen it.
* **Alternatives.** Host talks to the connector directly (no allow-list layer, pipe exposed to the agent's tools — rejected); connector embeds an MCP server (second STDIO/HTTP stack inside AutoCAD, large in-process attack surface — rejected); out-of-process COM automation only (no unified policy point — rejected).
* **Trade-offs.** One more hop (latency, ≈ms); two codebases/languages.
* **Failure.** Connector absent/disabled ⇒ server returns `E_CONNECTOR_UNAVAILABLE`; health check keeps reporting `autocad_connected=false` truthfully.

### AD-02 Connector form: in-process managed .NET plug-in, target-gated
* **Decision.** A class library `net8.0-windows` referencing `AcDbMgd/AcMgd/AcCoreMgd` (S7), built for **AutoCAD 2026 through Update 1.1 (the owner's 2026.1.1)** (S2). **Update 1.2 and later move to .NET 10 (S2)** — a different build target. The connector refuses to start unless the host's reported AutoCAD build and the running .NET major version both match its compiled target (`E_TARGET_MISMATCH`, audited).
* **Rationale.** The managed API is Autodesk's supported route to documents, locks and transactions (S1, S6); in-process access is the only way to see *live, unsaved* state without touching files.
* **Alternatives.** COM out-of-process (works from the server but hides locking (S6), marshals per property, and any compromised caller can drive the whole COM surface — rejected); headless `AcCoreConsole`/ReadDwgFile (reads files from disk — different risk class, **future "offline READ"**); ObjectARX C++ (memory-unsafe — rejected); AutoLISP/script bridge (arbitrary code strings — rejected); Autodesk cloud APIs (forbidden by project boundary).
* **Trade-offs.** A plug-in bug can crash AutoCAD (mitigated by AD-13/14 and thin design); version-specific builds; .NET 8 end of support (Nov 2026) vs AutoCAD 2026.1.2 → .NET 10 — the owner should **not** update AutoCAD past 2026.1.1 until a .NET 10 build exists.
* **Failure.** Wrong target ⇒ refuse to load/start (fail closed).

### AD-03 Threading and dispatch
* **Decision.** The pipe server runs on background threads that do **only** framing, authentication and schema validation, then hand a validated request to the dispatcher through a bounded slot (**depth 1 in v1** — exactly one request may be pending or executing; a second ⇒ `E_BUSY`). A dispatcher on the **AutoCAD main thread** (captured `SynchronizationContext`/`Idle` pump) executes **one request at a time**, in slices of ≤ 200 ms of work, and returns control to AutoCAD between slices. **No API call is ever made from a background thread; `SendStringToExecute`/command-line injection is banned.**
* **Rationale.** Main-thread affinity is the conservative assumption (§3 gap); the Idle/slice model keeps AutoCAD responsive and means reads do not run in the middle of the user's command.
* **Alternatives.** Run on the pipe thread (unsafe; rejected); `SendStringToExecute` custom command (turns data into command-line text — injection channel; rejected); `Editor.Command*` (same; rejected); a timer thread (same defect as pipe thread).
* **Trade-offs.** Throughput is bounded by AutoCAD idle time; long queries become multi-slice with a cursor (PROTOCOL §7).
* **Failure.** Slot occupied ⇒ `E_BUSY` + `retry_after_ms`; a request past its deadline is aborted at the next slice boundary ⇒ `E_TIMEOUT`.

### AD-04 Document identity, activation and multi-drawing behaviour
* **Decision.** The connector keeps a registry of open documents. Each is exposed by an **opaque `doc_session_id`** (random, per open) with an **identity record**: `fingerprint` (the database's persistent identity at attach — `Database.FingerprintGuid`, **API semantics to be confirmed, RS-02**), `version` (`VersionGuid`/`DBMOD` at observation), `saved` flag, and a salted hash of the path (never the path). *Every* request names a `doc_session_id`; the connector resolves it to **that** `Document` — **never `MdiActiveDocument`**. The active drawing changing mid-request therefore cannot redirect a read; if the targeted document is closed/disposed, the request ends with `E_DOC_CLOSED`. Pre- and post-read `version` are compared; a difference returns the (possibly torn) data flagged `consistency:"changed_during_read"` or, for strict tools, `E_DOC_CHANGED`.
* **Rationale.** Autodesk documents the document-vs-application context distinction and that code touching a non-current document must lock (S1, S6); explicit binding removes the "which drawing am I reading" ambiguity that makes approvals and audits meaningless.
* **Alternatives.** Use the active document (race with user switching tabs — rejected); identify by file name/path (renames, unsaved drawings, leaks paths — rejected); identify by title (spoofable text — rejected).
* **Trade-offs.** The client must call `cad_list_documents` first; ids are invalid after a restart (by design).
* **Failure.** Unknown/stale id ⇒ `E_DOC_NOT_FOUND`; `SaveAs`/rename ⇒ `fingerprint` unchanged but `path_hash` changes, reported, not silently followed (TH-24).

### AD-05 Locks and transactions (read-only discipline)
* **Decision.** Because our code runs from the Idle pump (a *modeless* context, S1/S6), it acquires a document lock **with `promptIfFails=false`** (no UI prompt) whenever the target is not provably in a quiescent command context; on failure ⇒ `E_BUSY`. Inside, a transaction is opened, objects are opened **`OpenMode.ForRead` only**, and the transaction is **always `Abort()`ed, never `Commit()`ed**, so even an accidental write is discarded. A static **banned-symbol list** (§CTL-03) prevents `UpgradeOpen`, `OpenMode.ForWrite`, `AppendEntity`, `AddNewlyCreatedDBObject`, `Erase`, `Save*`, `Database.ReadDwgFile`, `DocumentManager.Open/Add/…Close*`, `MdiActiveDocument` setter, `SetSystemVariable`, `SendStringToExecute`, `Editor.Command*`, `Application.Invoke`, and writes to `Transient`/selection/UI state from compiling into the assembly.
* **Rationale.** Defence in depth: ban (compile time) + ForRead (API) + Abort (transaction) + latch (runtime, CTL-17).
* **Alternatives.** `Commit()` for reads (conventional but turns any accidental modification into a persisted one — rejected); shared/"read" lock mode (may exist; semantics unconfirmed — **RS-01**; adopting it is an *optimisation* that must not weaken the Abort/ForRead rules); no lock (violates S1/S6 for modeless access — rejected).
* **Trade-offs.** A write lock held for a read would block the user's commands: lock hold time is bounded by the 200 ms slice and measured (AC-15).
* **Failure.** Any exception ⇒ transaction aborted, lock disposed in `finally`, connector fault counted (CTL-21).

### AD-06 Loading, enablement, shutdown
* **Decision.** v1 ships as a **signed** assembly loaded by an explicit user action (`NETLOAD`, later a `.bundle`), from a folder on `TRUSTEDPATHS`, with `SECURELOAD ≥ 1` left on (S2–S5). **No autoload in the read-only phase.** After load the connector is **disabled**; the pipe does not exist until the user runs **`CCB_ENABLE`**, which shows a disclosure ("drawing content you expose will be visible to the AI assistant and transmitted to its provider", CTL-18), lets the user pick which open documents are exposed, creates the pipe and writes the per-run key file (CTL-11). `CCB_DISABLE`, closing AutoCAD, 60 minutes without a valid request (configurable downward only) or any read-only violation tears everything down: pipe closed, key file deleted, queue drained with `E_SHUTDOWN`, in-flight transaction aborted, audit record sealed.
* **Rationale.** Trusted-location loading is Autodesk's own security model (S3–S5); making enablement a human, in-AutoCAD action puts the first authority switch on a channel the agent cannot write (principle 1).
* **Alternatives.** Autoload bundle in `%PROGRAMFILES%\Autodesk\ApplicationPlugins` (trusted without signature check (S4) but needs an elevated, **system-wide** install — outside current authority and enlarges standing exposure — **deferred to a later mission**); per-user `%APPDATA%` bundle (same-user writable ⇒ tamperable, signature required); always-on pipe (standing attack surface — rejected).
* **Trade-offs.** Human must re-enable after each AutoCAD start (friction = a feature).
* **Failure.** Load failure/`SECURELOAD` denial ⇒ nothing listens; `cad_health_check` stays false.

### AD-07 IPC transport — named pipe (comparison)
| Option | Peer identity | Access control | Remote reachability | Verdict |
|--------|---------------|----------------|---------------------|---------|
| **Windows named pipe** | `GetNamedPipeClientProcessId`/`ServerProcessId`, token via impersonation (S10) | explicit DACL; `CurrentUserOnly` (S11); logon-SID trick (S9) | `PIPE_REJECT_REMOTE_CLIENTS` (S8) | **chosen** |
| Loopback TCP | none (any local process, browsers, DNS rebinding) | none | a *network listener* (**forbidden by the mission**) | rejected |
| AF_UNIX socket | **none** — no credentials passing on Windows (S12) | file permissions | local only | rejected (no peer identity) |
| COM/DCOM server | COM security (complex, wide surface) | DCOM ACL | possible | rejected |
| Shared memory + events | none | handle/ACL | local | rejected (custom sync, no identity) |
| File drop / polling | none | file ACL | local | rejected (TOCTOU, latency) |
| AutoCAD child-process broker | n/a | n/a | n/a | rejected (AutoCAD must never spawn tools) |
* **Server side options.** `NamedPipeServerStream` with `PipeSecurity` granting only the current user SID `ReadWrite|Synchronize` (+ `FirstPipeInstance | CurrentUserOnly`, `maxInstances=1`); native flags `PIPE_REJECT_REMOTE_CLIENTS`; **no `PipeAccessRights.CreateNewInstance` for anyone else** (S9 notes `FILE_GENERIC_WRITE` implies create-instance).
* **Client side (Python).** Open with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` so the connector **cannot impersonate** the MCP server's token (S10), and verify the server PID (CTL-10).
* **Failure.** Name already taken (squatter) ⇒ `FirstPipeInstance` makes the connector refuse to listen and audit `E_PIPE_SQUATTED`; the client refuses a server whose PID/image fails verification.

### AD-08 Peer authentication and session establishment
Three independent layers (details in PROTOCOL §3): (1) **OS**: DACL + reject-remote + first-instance + single instance. (2) **Peer identity**: each side resolves the other's PID (`Get…ProcessId`), opens the process by handle, checks the image path (client must be the project's `.venv\Scripts\python.exe`; server must be `acad.exe` under `%ProgramFiles%\Autodesk\AutoCAD 2026\`) and Authenticode publisher; the client's command line must contain `-m claude_cad_bridge.server`. **This is a heuristic, not a boundary** — a same-user attacker can imitate it (N-5, TH-05) — and is labelled so. (3) **Cryptographic handshake**: per-run 256-bit key `K` created by the connector at `CCB_ENABLE` and stored in a current-user-only file; mutual HMAC-SHA-256 proofs over a hash of the canonical `hello` and `hello_ack` so that **every negotiated parameter is authenticated** (KG-1, closed by the CCB-IPC/2 amendment), plus both PIDs, with `proof_c` binding `proof_s` and a key-confirmation in `auth_ok` (reflection-resistant, vectors TV-03); failures are throttled (3 / min ⇒ 60 s lock-out). (4) **Per-message authentication (G1A.2, CCB-IPC/3, implemented in the Python model only):** after the handshake both ends derive one key per direction from `K` and the session transcript (`K` itself never MACs a frame) and every frame carries a 32-byte HMAC-SHA-256 tag over a hidden per-direction counter, the length and the payload; a frame is authenticated **before** its JSON is parsed, and nothing is sent after a failure. The latch from untagged to tagged is local and one-way, and there is no "no MAC" mode (normative text: PROTOCOL §14).
* **What this does and does not buy.** It stops *other users*, wrong/stale instances, name squatting by a non-key-holder, cross-talk between sessions and replay of old traffic, and (G1A.2) injection, alteration, reordering, replay, duplication and silent truncation of frames **inside** an established session by any party that does not hold `K` (defence in depth: an in-path attacker without `K` should not exist under a correct DACL). It does **not** stop a malicious process of the *same user* that can read `K` (N-5). That is why the *integrity* of future writes never depends on IPC authentication but on a human act inside AutoCAD (AD-11).
* **Alternatives.** DPAPI-wrapped key (same-user decryptable — adds nothing); client certificates over pipe (no TLS here; complexity); unauthenticated pipe relying on DACL only (rejected: squatting and stale-instance confusion remain).
* **Failure.** Any mismatch ⇒ immediate close, audit `E_AUTH`, no response body (no oracle). After the latch a frame whose tag does not verify ends the session with the audit-only code `E_FRAME_AUTH` and nothing is sent; a `shutdown` is a two-way half-close, and an end without both `shutdown`s is an audited abrupt end (PROTOCOL §14 N-10).

### AD-09 Protocol envelope (summary — normative text in the Protocol document)
Length-prefixed frames (`"CCB3"` magic = protocol version 3, `u32` big-endian length, UTF-8 canonical JSON, and after the handshake a 32-byte HMAC tag per frame), handshake cap 4,096 bytes, default cap 1 MiB (hard cap 4 MiB) decided from the header **before** any body byte is stored, closed schemas, duplicate-key/NaN/depth rejection, single in-flight request, `request_id` UUID (replay set per session) + monotonic `seq`, deadlines and cancel, heartbeat, explicit version negotiation with highest-common selection and fail-closed on none, **capability ceiling announced by the connector (`max_class`) that the server cannot override**.

### AD-10 Tool taxonomy — READ / PROPOSE / COMMIT (unambiguous)
| Class | Definition (all conditions must hold) | Authority needed | Implemented in v1 |
|-------|----------------------------------------|------------------|-------------------|
| **READ** | no change to the drawing database, drawing files, AutoCAD session state (selection sets, current layer/space, system variables, active document, view, undo stack, `DBMOD`, UI), host files or any other system; repeatable; bounded output | connector enabled by the human (CTL-07) | **YES — the only class** |
| **PROPOSE** | computes a *change plan* from the current state; stores it connector-side; **applies nothing**; may show *display-only* preview graphics (a documented exception that makes it **not** READ) ; produces `proposal_id`, `payload_hash`, `expires_at`, a connector-generated human summary and a challenge | READ authority **plus** class ceiling raised ≥ PROPOSE by a human | **NO — reserved, rejected `E_CLASS_FORBIDDEN`** |
| **COMMIT** | applies one previously proposed, human-approved plan; arguments are **only** `proposal_id` (+ `challenge_id`); no free-form parameters; single use; one undo group | a *fresh, single-use human approval* made in AutoCAD for that exact proposal | **NO — reserved, rejected `E_CLASS_FORBIDDEN`** |
* **Rules.** (1) Class is a property of the **tool** fixed in a compile-time table in *both* server (`ToolSpec.read_only` + registry) and connector; it is never a request field. (2) There is **no argument** named `approved`, `confirmed`, `user_said_yes`, `force`, … — closed schemas reject unknown fields (TH-16). (3) An LLM statement such as "the user approved" has **no authority**; the only authorization is the connector's own record of a human UI decision (AD-11). (4) Anything ambiguous is classed *up* (READ → PROPOSE → COMMIT). (5) Changing session/UI state (select, zoom, regen, set layer) is **not** READ.
* **Candidate v1 READ tools (names reserved, none implemented or registered now):** `cad_connector_status`, `cad_list_documents`, `cad_get_document_summary` (units, extents, layer/entity counts, `version`, `saved`), `cad_list_layers`, `cad_query_entities` (type/layer/bbox filters, paged, handles + minimal typed properties), `cad_get_entity`. **Excluded from READ:** open/read DWG files from disk, plot/export/audit/purge/save, zoom/select/regen, free-text command execution, arbitrary system-variable access (only an allow-listed set is readable).

### AD-11 Approval protocol (for the future PROPOSE→COMMIT path) and the host question
* **Decision.** Approval is a **connector-side state machine** whose only input is a human click in an AutoCAD dialog (optionally strengthened by Windows Hello user presence, S13). No bearer approval token ever crosses the pipe, so there is nothing for the agent to steal, replay or forge.
  `PROPOSED → CHALLENGED → {APPROVED | REJECTED | EXPIRED | CANCELLED | INVALIDATED} → COMMITTING → {COMMITTED | FAILED}`.
  * **Challenge:** 128-bit `challenge_id` + 128-bit single-use `nonce`, TTL 120 s (hard max 300 s), one outstanding challenge per document.
  * **Binding:** `payload_hash = SHA-256("CCB-PAYLOAD-V1\n" ‖ canonical_json(binding))` where `binding` contains operation name+version, the **document identity** (`doc_session_id`, `fingerprint`, `version`), the **exact target entities** (handles + per-entity state hash), the **canonical parameters** (fixed-point decimal *strings*, no floats), protocol version, connector build and `expires_at` (vector TV-02). The dialog displays the connector-generated summary and `XXXX-XXXX` (first 8 hex of the hash); **default button is Reject**, Esc = Reject; no "always allow", no remembered decisions.
  * **COMMIT** recomputes the binding from the *current* document **inside the same lock/transaction as the write**; any difference (document edited, closed, saved-as, connector restarted, TTL passed, superseded) ⇒ `INVALIDATED`/`E_STALE_PROPOSAL`, nothing applied. The nonce is consumed on first use whatever the outcome.
  * **Audit of decision source** (`human_ui_dialog`, `human_os_consent`, `timeout`, `agent_cancel`, `system_invalidated`; **never** `llm_statement`; `policy_auto` is forbidden for COMMIT).
* **Rationale.** Any channel the agent can read cannot hold a secret from it, and any UI the agent can drive (`computer-use`, UI Automation) can be clicked by it — hence the optional OS user-presence factor for COMMIT (RS-05) and the principle that *integrity of writes never depends on the host*.
* **Alternatives.** Approval in the host UI only (host behaviour unproven, differs per app — rejected as sole control); LLM-confirmed approval (no authority — rejected); a bearer token returned to the client (stealable/replayable — rejected); typed challenge code echoed through the chat (the agent sees it — rejected).
* **Investigation — does the real Claude Desktop host support `anthropic/requiresUserInteraction`? (P-1)** Method: read-only scans of the installed app bundles and CLI binary (no execution, no config change). **Findings (static, version-locked to Desktop 6.28899.6.0 and CLI 2.1.330):**
  1. *Desktop main process (`app.asar`)* defines the key and a **strict** `=== true` test on a tool's `_meta`; the permission callback `createCanUseTool` receives a `requiresUserInteraction` flag and **treats any value other than `undefined`/`false` as "requires interaction", which removes the call from the callback's "plain request" classification** (the downstream effect of that classification on the approval card was **not** traced); the host↔engine `can_use_tool` request carries `requires_user_interaction` (boolean); tool hints sent upstream include `requires_user_interaction`; session kinds named in the same module include `ccd` (Claude Code in Desktop) and `cowork`; the app's own credential tools are published with `_meta:{"anthropic/requiresUserInteraction":true}`.
  2. *Renderer (`ion-dist.asar`)* has an approval card/elicitation record with a `requiresUserInteraction` field, "default to No" handling, an auto-respond helper that **skips** requests with `requiresUserInteraction === true`, a helper that **forces** the flag for tools under an org "ask" policy, and one tool-list sanitiser that uses a **looser** test (anything other than `undefined`/`false`) — so the value must always be the JSON boolean `true`, which our server already emits.
  3. *CLI (`claude.exe` 2.1.330)* recognises the key beside `searchHint`, `alwaysLoad`, `maxResultSizeChars`, `reportsUploads`, and its control-protocol schema describes the `requires_user_interaction` field of a `can_use_tool` request as "True when one-tap Approve/Deny must not be offered" (i.e. the host is expected to route the call to the full approval card).
  **Conclusion:** the Desktop host **contains code that handles the key** for Claude-Code-in-Desktop, Cowork and the Chat renderer. This is **static evidence only**. **Runtime behaviour — an actual prompt appearing, Deny reaching the server as a refusal, no "don't ask again" — is NOT verified in any host**, because no flagged tool exists and none may be added in this mission. Claude Code documentation (S14) does not prove Desktop behaviour and is not used as proof of it. Therefore **no safety property of this design depends on the host prompt** (AD-11 decision above); the host prompt is defense-in-depth, and runtime verification is a precondition for *relying* on it (HV-01…HV-06, AC-60…65).
* **Failure.** Dialog dismissed/Esc/timeout ⇒ `REJECTED`/`EXPIRED`; AutoCAD closes ⇒ everything `INVALIDATED` (nothing persists across restarts).

### AD-12 Audit architecture
* **Decision.** Two independent append-only JSON-Lines logs correlated by `request_id`: the **connector audit** (inside AutoCAD) and the **server audit** (extends the existing metadata-only `mcp_policy_decisions.log` pattern). Each record carries `prev_hash` and `hash = SHA-256(prev_hash ‖ canonical(record))` (vector TV-04); every response carries the connector's current chain head, which the server records (and vice-versa), so **truncation or rewriting of either file is detectable by comparison with the other**. Files are opened append-only (`FileSystemRights.AppendData`), in a current-user-only folder, rotated daily, each sealed segment ends with a `seal` record (count + last hash). Retention **≥ 365 days** (engineering record), no automatic deletion. An offline verifier (`verify-audit`, future) recomputes chains and cross-checks heads.
* **Fields (metadata only):** `ts_utc`, `rec_id`, `seq`, `request_id`, `session_id`, client identity (MCP `clientInfo` name/version **as reported, untrusted** + peer image-path hash + PID + process start time), `tool`, `class`, `doc_id_hash` (salted), `challenge_id`/`payload_hash` (future), `decision`, `decision_source`, `result` (`ok` or `E_*`), `entities_returned`, `bytes_out`, `duration_ms`, `prev_hash`, `hash`. **Never:** drawing paths/titles, entity content, text, attribute values, filter *values*, LLM free text.
* **Honest limit.** A same-user process that can both write files and read `K` can rewrite *both* logs consistently — the logs give **tamper-evidence against partial and accidental modification**, not tamper-proofing against a fully compromised account (N-5). A future external anchor (printout/other machine) is out of scope.
* **Failure.** If the connector cannot append an audit record it **refuses the operation** (`E_AUDIT_UNAVAILABLE`) — no un-audited reads.

### AD-13 Read-only engineering safety
* **Read-only DB boundary:** CTL-03/04/17 above. **Accidental-write prevention:** class table is `const`, dispatch is a closed `switch` on known tool ids (no reflection, no dynamic code, no scripting, no `eval`), banned-symbol analyzer is a **build-breaking** gate, and an integration test injects a forbidden call to prove the gate fires (negative control). **Rollback:** a read-only connector has no data to roll back; unload = `CCB_DISABLE` + remove load entry (ROLLBACK §4.8).
* **Resource limits (defaults; tunable only downward):** ≤ 50,000 objects *scanned* and ≤ 5,000 *returned* per request; page size 200; response ≤ 1 MiB; request deadline 10 s (max 60 s); work slice 200 ms; allocation budget 64 MiB per request; nested-block/xref recursion depth ≤ 16 with a visited set; strings truncated at 4,096 chars; arrays ≤ 10,000.
* **Malformed/malicious geometry:** non-finite or absurd coordinates (|x| > 1e12) are mapped to `null` + `non_finite:true` (JSON has no NaN/Inf); zero-length/degenerate entities reported as such; proxy/unknown/OLE objects reported by type only, **never opened deeply**; self-referential or cyclic block/xref structures stop at the visited-set/depth limit with `E_LIMIT`; extremely dense objects (hatch loops, polylines with millions of vertices) are *counted* but their vertex data is capped (`vertices_truncated`). Text is control-/bidi-/zero-width-stripped and marked `untrusted_content:true` (TB-1).
* **Failure isolation:** every dispatcher call is wrapped so **no exception crosses into AutoCAD**; faults are counted (CTL-21: 3 faults in 10 minutes ⇒ self-disable + audit). In-process isolation is *not* available in .NET 8 (no AppDomains) — the thin-connector rule is the mitigation.

### AD-14 Failure handling and recovery
| Event | Connector | MCP server | Human-visible |
|-------|-----------|------------|---------------|
| AutoCAD crash/exit | process gone; key file stale (PID not alive ⇒ ignored) | pipe broken → `E_CONNECTOR_UNAVAILABLE`, exponential back-off with jitter (1 s → 60 s), **never launches AutoCAD** | `autocad_connected=false` |
| Pipe disconnect mid-request | request aborted, transaction aborted, audited `aborted` | in-flight call fails once; no automatic replay of the request (idempotent READ may be *re-issued by the client* with a **new** `request_id`) | tool error |
| MCP server restart | old session dropped (no resumption); queue drained; waits for a new `hello` | new handshake, new `session_id` | none |
| Stale connection (peer silent) | heartbeat 5 s, drop after 15 s | same | none |
| Duplicate connector instance | second `CCB_ENABLE` refuses (`FirstPipeInstance`) | — | message in AutoCAD |
| Read-only violation detected | latch ⇒ disable, audit, require human re-enable | `E_CONNECTOR_DISABLED` | message in AutoCAD |
| Future COMMIT fails midway | transaction abort + undo-group rollback, `FAILED` audit with pre/post state hashes | surfaces error | message in AutoCAD |
No data-loss path exists in v1: nothing is written, saved or locked beyond the 200 ms slices; AutoCAD's own autosave/recovery is unaffected (AC-12 asserts `DBMOD` and the undo stack unchanged).

## 5. Host coverage matrix (P-1, P-2)

Legend: **VERIFIED** = observed on this machine this engagement · **DOCUMENTED** = stated in a vendor document I read (S14) · **INFERRED** = deduced, incl. *static code reading* (S15) · **UNKNOWN** = not established. "—" = not applicable.

| Control / property | Desktop **Chat** | Desktop **Cowork** | **Claude Code**, session rooted in `D:\Claude-CAD-Bridge` | **Claude Code**, session rooted elsewhere |
|--------------------|------------------|--------------------|-----------------------------------------------------------|-------------------------------------------|
| Server tools reachable | INFERRED (same `mcpServers` config; Chat not exercised) | **UNKNOWN** (runs in a sandbox VM — `cowork-svc.exe`, `smol-bin.x64.vhdx` present — reachability of host STDIO servers not established) | **VERIFIED** (`cad_health_check` executed 2026-11-30) | INFERRED (same app-level server instance; not tested) |
| `requiresUserInteraction` honoured (prompt every call) | INFERRED (static: renderer card + flag handling); **runtime UNVERIFIED** | INFERRED (static: `cowork` session kind in the same handler); **runtime UNVERIFIED** | DOCUMENTED (S14) + INFERRED (static: CLI + main process); **runtime UNVERIFIED** | same as left (flag lives in server metadata, independent of cwd) — DOCUMENTED/INFERRED, **runtime UNVERIFIED** |
| Project hook gate (layer 2) applies | — (hooks are a Claude Code feature) INFERRED | **UNKNOWN** | **VERIFIED** (allow, deny-rule override, fail-closed ×2; blocked calls never reach the server) | **not loaded** — DOCUMENTED (project settings affect only sessions rooted there); not live-tested |
| Permission mode `auto` classifier can approve MCP calls | — / UNKNOWN | UNKNOWN | **VERIFIED** (`accept/config/classifier`, no human) | DOCUMENTED/INFERRED (mode is session-level) |
| Human Allow/Deny path for an MCP tool proven | **UNKNOWN** | **UNKNOWN** | **NOT VERIFIED** for MCP tools (a human dialog is proven only for `AskUserQuestion`, `source:user_temporary`) | **UNKNOWN** |
| Safe if *all* host controls are absent or fail | **YES by design** — the connector's own ceiling (READ only) and, later, its AutoCAD-side approval apply in every host (CTL-01, CTL-22) | same | same | same |

**Reading the matrix.** (1) The **only** property that holds in every column is the connector's own enforcement. (2) The permission layers (`requiresUserInteraction`, hooks, classifier) differ by app and by working directory — P-2 is a real coverage difference and is **closed by architecture, not by configuration**: no write capability may exist in a column where the host controls are UNVERIFIED unless the connector approval is present. (3) Enabling PROPOSE/COMMIT requires HV-01…HV-06 (Acceptance §6) to be run by a human and recorded.

## 6. Control catalogue (control → threats → acceptance tests; phase: **G1** = fake-peer tests, **G2** = real AutoCAD read-only, **G3** = approval/COMMIT, **now** = exists today)

| ID | Control | Mitigates | Phase | Tests |
|----|---------|-----------|-------|-------|
| CTL-01 | Class ceiling enforced in the connector (`max_class=READ`; PROPOSE/COMMIT → `E_CLASS_FORBIDDEN`) | TH-02,15,16 | G1 | AC-11 |
| CTL-02 | Server registry allow-list, closed schemas, `read_only` mandatory, capability flags False | TH-04,15,16 | now | existing tests; AC-03 |
| CTL-03 | Banned-symbol analyzer (build-breaking) + review; assembly cannot reference mutating APIs | TH-15 | G1 | AC-10 |
| CTL-04 | `ForRead` only, transaction always aborted | TH-15 | G1/G2 | AC-13 |
| CTL-05 | Explicit `doc_session_id` binding; never `MdiActiveDocument`; pre/post version compare | TH-10,22,24 | G2 | AC-14 |
| CTL-06 | Main-thread dispatch; lock with `promptIfFails=false`; busy ⇒ `E_BUSY` | TH-11,14 | G2 | AC-15 |
| CTL-07 | Default-off; human `CCB_ENABLE`; runtime-only authority; idle auto-disable | TH-05,17 | G2 | AC-19, AC-55 |
| CTL-08 | Signed assembly, TRUSTEDPATHS/SECURELOAD respected, no autoload v1 | TH-19 | G2 | AC-81 |
| CTL-09 | Pipe DACL (current user only), reject remote, first/single instance, `CurrentUserOnly` | TH-05,06 | G1 | AC-20…22 |
| CTL-10 | Bidirectional peer checks (PID→image/publisher; client refuses impersonation) | TH-05,06 | G1 | AC-24 |
| CTL-11 | Per-run key + mutual HMAC handshake, throttle/lock-out, key-file ACL & lifecycle | TH-06,07 | G1 | AC-23,33,34 |
| CTL-12 | Strict framing (magic, length cap before allocation, timeouts, closed schemas, depth/dup-key/NaN rejection) | TH-12,14 | G1 | AC-25,26 |
| CTL-13 | Version negotiation fail-closed; .NET/AutoCAD target gate | TH-19,20 | G1 | AC-27,82 |
| CTL-14 | Unique `request_id` (replay set), monotonic `seq`, deadline, cancel, single in-flight | TH-07,14 | G1 | AC-28,29,31,32 |
| CTL-15 | Output bounding + sanitisation; `untrusted_content`; non-finite handling | TH-01,12,21 | G1/G2 | AC-18 |
| CTL-16 | Resource budgets (scan/return/time/alloc/depth) | TH-12,14 | G1/G2 | AC-51 |
| CTL-17 | Read-only-violation latch (DBMOD/VersionGuid) ⇒ self-disable | TH-15 | G2 | AC-12,16 |
| CTL-18 | Data minimisation, per-document opt-in, path hashing, disclosure at enable (the disclosure text also states that results are not an engineering or code-compliance verification) | TH-03,21,23 | G1/G2 | AC-17,19 |
| CTL-19 | Connector audit: append-only hash chain, seal, retention, ACL | TH-13 | G1 | AC-40…45 |
| CTL-20 | Server audit mirror + cross-anchored chain heads | TH-13 | G1 | AC-42 |
| CTL-21 | Failure isolation: thin plug-in, exception boundary, circuit breaker | TH-11,12 | G1/G2 | AC-52,54 |
| CTL-22 | Approval state machine (challenge, nonce, TTL, payload-hash binding, invalidation, reject/cancel) | TH-08,09,10,16 | G3 | AC-70…77 |
| CTL-23 | User-presence factor for COMMIT (Windows Hello) | TH-05,08 | G3 | AC-78 |
| CTL-24 | Host independence: host prompts/hooks are defense-in-depth; `requiresUserInteraction` always emitted for non-READ | TH-17,18 | now | AC-79; HV-01…06 |
| CTL-25 | Restart/stale handling: no resumption, stale key detection, back-off, never launch AutoCAD | TH-11 | G1 | AC-30,53 |
| CTL-26 | Connector build integrity: locked NuGet restore, reproducible build, signature | TH-19 | G3 | AC-80 |
| CTL-27 | Rollback procedures + drill | all | **now (done)** | AC-06 |
| CTL-28 | Config monotonicity: files may only *narrow* authority | TH-17 | G1 | AC-19 |
| CTL-29 | Synthetic malformed-geometry corpus (no DWG used) | TH-12 | G1 | AC-50 |
| CTL-30 | Kill switches (`CCB_DISABLE`, remove `mcpServers` entry) | TH-05,11 | G2 | AC-55 |

## 7. Prior findings — how this design resolves them

| Finding | Statement | Resolution here | Status after Mission 3 |
|---------|-----------|-----------------|------------------------|
| **P-1** | Human prompt path unproven in Claude Desktop | Static evidence that Desktop handles the key (AD-11); **runtime unproven**; **no safety property depends on it**; HV-01…06 gate any reliance | Open (runtime) — **no longer a design dependency** |
| **P-2** | Coverage differs by session/app | Host coverage matrix §5; connector enforcement is host-independent (CTL-01/22) | Closed by architecture; matrix keeps differences visible |
| **P-3** | Agent may modify its own policy | Connector authority is *runtime, human-set, monotonic* (CTL-07/28); repo policy remains detective; the connector's class table is compiled in signed code | Mitigated for the connector; repo gate still detective-only |
| **P-4** | Same-user tampering with hook/settings/venv | Not preventable (N-5); detective (tests, `git diff`, audit cross-anchoring); connector does not trust the hook | Accepted |
| **P-5** | Hook version dependence / fail-open on old Claude Code | Hook is not in the connector's trust base; `requiresUserInteraction` + connector ceiling still apply; version minimum recorded as a startup check in the future server (≥ 2.1.295) | Accepted; re-verify after app updates |
| **R-7** | Future AutoCAD write path = design gate | Write path **designed** (AD-10/11, CTL-22/23) but **not implemented**; gate = G3 conditions + HV + owner decision | Design gate satisfied for *design*; implementation still blocked |
| **N-5** | Same-user trust boundary | Explicit per-class statement: READ over the pipe adds little beyond what a same-user process can already do on disk, but exposes *live unsaved state*; COMMIT must not depend on same-user-forgeable factors (CTL-23); logs are tamper-*evident* only | Accepted, bounded |

## 8. Phasing and gates

| Gate | Content | Preconditions | Status |
|------|---------|---------------|--------|
| **G0** | This design set, consistent, reviewed | — | met (design set of 2026-11-30) |
| **G1** | Connector protocol + server client implemented and tested **against a fake connector/peer** (no AutoCAD); banned-symbol analyzer; audit chain | G0 accepted; owner authorises code | **partly met (2026-12-02)**: protocol, client and connector state machines and the audit chain exist as a Python model against an in-memory peer (G1A, G1A.1, G1A.2); open: banned-symbol analyzer (needs .NET), use by the MCP server, AC-13, 34, 44, 45, 50, 52 |
| **G2** | Real AutoCAD 2026.1.1, read-only, **synthetic test drawing created by the owner**, `AC-10…19, 50…55` pass | G1 green; owner-run `CCB_ENABLE`; data-governance decision on cloud disclosure (TH-03) | future |
| **G3** | PROPOSE/COMMIT | G2 green + **HV-01…06 executed by a human** + Windows-Hello feasibility (RS-05) + separate directive | future |

Still forbidden now: connector code, AutoCAD interaction, DWG/DXF access, new MCP tools, flipping any capability flag, host or user-level setting changes, listeners.

## 9. Open research items (must be closed before the corresponding gate)
| ID | Item | Needed by |
|----|------|-----------|
| RS-01 | `DocumentLockMode` values; is a read/shared lock available and appropriate; lock behaviour while a command is active | G2 |
| RS-02 | `Database.FingerprintGuid`, `VersionGuid`, `DBMOD` semantics (when they change; effect of SaveAs, xref reload, undo) | G2 |
| RS-03 | Confirm main-thread affinity statement and `Application.Idle` firing rules for 2026.1.1 in an official page | G1 |
| RS-04 | Bundle/`NETLOAD`/TRUSTEDPATHS load behaviour of a .NET 8 assembly on 2026.1.1 (S2–S5 are generic) | G2 |
| RS-05 | Windows Hello consent from inside `acad.exe` (hwnd ownership, secure-desktop behaviour, availability on the owner's PC); alternative OS-presence factors | G3 |
| RS-06 | Data-governance decision: drawings returned to the model leave the machine (cloud model) — owner/legal rule per project classification | G2 |
| RS-07 | Runtime behaviour of `requiresUserInteraction` in each host (HV-01…06) using a **test-only** server in a throw-away config | G3 |
