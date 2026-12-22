# Threat model and red-team review — POC-01

> **Historical record (POC-01, 2026-11-30).** This document describes the first phase: a server with one tool and no AutoCAD connection.
> The current state, six read-only tools and the AutoCAD plug-in, is described in [AUTOCAD_READ_CONNECTOR.md](AUTOCAD_READ_CONNECTOR.md); the security
> properties that hold today are in [SECURITY.md](../SECURITY.md).

Date: 2026-11-30 · Scope: the POC-01 server as built, plus the proposed Claude Desktop launch. Method: design review of the source, SDK source
review (v2.3.0), adversarial probes against the live server (scratch scripts, not kept in the project), and the automated tests listed in
POC_ACCEPTANCE.md. **Unresolved findings are listed, not hidden** (see "Open findings").

## 1. Assets, actors, trust boundaries

* **Assets:** the owner's user account and files; AutoCAD drawings (not reachable in POC-01); the integrity of `src\` and `.venv\`; Claude
  Desktop configuration; (future) engineering decisions made from tool output.
* **Actors:** (a) *the model / a prompt-injected model* — can send arbitrary `tools/call` requests through Claude Desktop; (b) a local
  process or user with write access to the project folder; (c) a malicious/compromised PyPI package or SDK release; (d) a buggy host sending
  malformed protocol traffic.
* **Boundaries:** Claude Desktop ⇄ server (two pipes); server ⇄ OS (none used beyond stdio, stderr, optional log file); `.venv` ⇄ global Python.

## 2. Red-team findings (required format)

Severity scale: Critical / High / Medium / Low.

### R-1 Can a malicious MCP request execute a shell command? — **Low**
* **Attack:** model calls tools such as `shell`, `exec`, `run_command`, `cad_health_check;calc`, `../cad_health_check`, `__import__('os').system('calc')`; or smuggles `{"command":"calc.exe"}` as an argument.
* **Mitigation:** no code path executes commands — the source scan test forbids `subprocess`, `os`, `socket`, `ctypes`, `eval/exec/compile/open/getattr…` (with a positive control proving the scanner detects violations). Tool lookup is an exact-match read-only dict. 26 unknown-name variants (case, whitespace, NUL, RTL-override/zero-width/homoglyph characters, path and shell-metacharacter forms, empty, 10 000 chars) are rejected with the handler counter at zero. Arguments are rejected by a closed schema; the handler takes none.
* **Remaining risk:** a vulnerability in a dependency (SDK, pydantic, starlette …) could be exploited via crafted protocol traffic. No such issue was found or searched for with an automated scanner (`pip-audit` not run).
* **Action:** before the connector phase, run a dependency audit and move to hash-pinned installs (see R-12).

### R-2 Could Claude gain unrestricted local filesystem access? — **Low**
* **Attack:** `resources/read file:///…`, `resources/list`, path arguments, a "read file" tool.
* **Mitigation:** no resource capability exists (all `resources/*`, `prompts/*`, `completion/*`, `roots/*`, `sampling/*`, `tasks/*` → *Method not found*; capabilities advertise `tools` only); no tool takes a path; no file API is used in `src` (only the opt-in `RotatingFileHandler` writing inside `logs\`); a snapshot test shows the handler changes no file in the project tree.
* **Remaining risk:** the process runs with the user's full privileges and no OS sandbox — containment relies solely on the absence of capability code (R-11 covers tampering). Log-file mode (opt-in) writes only to `D:\Claude-CAD-Bridge\logs`.
* **Action:** none now; for the connector phase, consider running the Python server under a restricted token/AppContainer.

### R-3 Could unexpected tool arguments bypass validation? — **Low** (was *Medium* before mitigation)
* **Finding during build:** the SDK's high-level `MCPServer` **silently ignores unknown arguments** and publishes an open schema (verified). Using it would have violated the "reject unexpected arguments" requirement.
* **Mitigation:** low-level `Server` + closed schema + own `jsonschema` validation of the *raw* arguments before the handler; start-up refuses any tool whose input schema is not closed. Automated tests: 11 hostile argument objects, 6 non-object types, a 500 KB payload. Ad-hoc probes (not in the suite): a 20 MB single-line payload (rejected in ≈30 ms, server stays up) and 200 000-level JSON nesting (server stays up).
* **Remaining risk:** none identified for this tool. Future tools with real parameters need per-field limits (length, range, pattern).
* **Action:** keep the "closed schema or fail at start-up" rule for every future tool.

### R-4 Could protocol diagnostics corrupt STDIO communication? — **Low**
* **Attack/failure:** a `print()`, a library warning, a traceback or a native write to fd 1 interleaves with JSON-RPC frames and breaks the host's parser.
* **Mitigation:** logging handlers target stderr only (test asserts no handler uses stdout); `print` and `.stdout` references are forbidden in `src`; the SDK additionally diverts fd 1 to stderr while serving — proven by a test whose handler calls `print`, `sys.stdout.write` and `os.write(1, …)`: all three canaries appear on stderr, none on stdout; every stdout line in every test is checked to be a JSON-RPC 2.0 message.
* **Remaining risk (Low):** if a host does **not drain stderr**, a long session could fill the pipe buffer and block the server. Volume is one INFO line per call (3 000 calls in 5.9 s were handled with stderr drained). Claude Desktop is documented to capture server stderr to log files.
* **Action:** consider WARNING as the default level or file-only logging once the call volume grows. Also note: malformed input lines are dropped silently by the SDK (no `-32700` reply) — safe, but a host waiting on a reply would time out.

### R-5 Could package installation affect the global Python environment? — **Low**
* **Mitigation:** `.venv` has `include-system-site-packages = false`; every install used `.venv\Scripts\python.exe -m pip`; `setup.ps1` verifies the interpreter prefix and never calls a bare `pip`. **Verified after the fact:** `find_spec('mcp')` and `find_spec('jsonschema')` are `None` in the global interpreter; global `pip list` contains only pip.
* **Remaining risk:** pip's *per-user cache* and `%TEMP%` (outside the project) were written during installs; build isolation downloaded `setuptools` into a temp environment. No configuration, PATH, registry or policy was changed.
* **Action:** `setup.ps1` now uses `--no-cache-dir`. Optional owner cleanup: `python -m pip cache purge`.

### R-6 Could the server expose a network port? — **Low**
* **Mitigation:** no HTTP/SSE code is started; `main()` accepts only `--version` (tests: `--transport/--port/--host` → exit code 2; help text contains no network words). Measured while serving: **no LISTENING TCP and no UDP sockets** in the server's process tree (positive-control test proves the detector sees a listener when one exists).
* **Observation:** the real interpreter holds one **ESTABLISHED loopback pair** (127.0.0.1:x ⇄ 127.0.0.1:y, owned by the same process) — asyncio's Windows event-loop self-pipe, not a listener, not reachable from outside.
* **Remaining risk:** the SDK installs HTTP server libraries (starlette/uvicorn) as dependencies; they are present but never imported for serving.
* **Action:** none.

### R-7 Could a future AutoCAD connector modify drawings without approval? — **Medium (design risk, not present today)**
* **Today:** no connector, no IPC, flags are constants, and a test asserts the three flags stay `false` even when matching environment variables are set.
* **Why Medium:** the planned architecture inevitably adds a write-capable component; a prompt-injected model could request destructive operations through it.
* **Required design controls (carry-forward):** typed, allow-listed operations only (never raw AutoCAD commands/LISP/shell); read-only by default; separate explicitly-enabled write tools with human approval per operation, dry-run/preview, automatic backup, and append-only audit; IPC restricted to the current user (named-pipe ACL), authenticated and size-limited; connector runs in the AutoCAD process using supported .NET APIs; a threat-model update and owner approval gate **before** any write capability is coded.
* **Action:** make "approval + audit design" the first deliverable of the connector phase.

### R-8 Are logs free of secrets? — **Low**
* **Mitigation:** the server logs only fixed messages, tool names it knows, and the *length* of unknown names; never argument keys or values. Canary test: a secret in an argument value, an unknown tool name and an unknown method name never appear in stderr; value/tool-name canaries never appear in stdout either. `DEBUG` (which could expose SDK payload logging) is not selectable. The health payload holds no personal or machine data.
* **Remaining risk:** the SDK echoes an unknown *method name* back to its own caller in the JSON-RPC error (not logged). Log files are plain text in `logs\` (opt-in).
* **Action:** keep secrets out of tool arguments by design; review log lines whenever a new tool is added.

### R-9 Can the process be terminated safely? — **Low**
* **Mitigation/evidence:** closing stdin → clean exit code 0 within the timeout; `terminate()` → exits, and **no process of the tree survives** (the venv launcher plus the real interpreter both end); the server holds no state, no temp files and no locks, so abrupt termination loses nothing.
* **Remaining risk:** none for POC-01; a future connector holding open drawings/transactions will need an explicit shutdown/rollback protocol.
* **Action:** define connector shutdown semantics in its design.

### R-10 Is the rollback procedure clear? — **Low**
* **Evidence:** `docs/CLAUDE_DESKTOP_INTEGRATION.md` gives a numbered backup/edit/rollback procedure that touches a single JSON key and installs nothing else (no extension, registry entry or service). Project-side rollback = delete the project folder (the only external traces are pip's cache and `%TEMP%`, see R-5).
* **Remaining risk:** the *active* config file path for the Store build is inferred, not confirmed — an edit to the wrong file would simply have no effect (fail-safe), but should be confirmed at step 6.
* **Action:** confirm via Settings → Developer → Edit Config during the approved integration.

### R-11 Project folder is writable by all authenticated local users — **Medium** (≈High on a shared PC) — **MITIGATED 2026-11-30** (see §4 and `ACL_HARDENING.md`)
* **Finding:** `icacls D:\Claude-CAD-Bridge` showed `NT AUTHORITY\Authenticated Users:(I)(M)` (Modify, inherited from the root of `D:`). Any local account could alter `src\` or `.venv\`; once Claude Desktop launches `python.exe` from that tree on each start, the change executes as the owner. A full-tree scan additionally found **explicit** `Authenticated Users: Modify` ACEs on `.venv\Scripts\python.exe` and `pythonw.exe` (copied from the Store interpreter) — the very binary that would be launched.
* **Mitigation (applied under the owner's approval):** inheritance from `D:\` detached; broad groups removed from the root and from the two executables; owner granted Modify explicitly; Administrators and SYSTEM unchanged. After: the only principals anywhere in the tree are Administrators, SYSTEM and the owner (plus Owner Rights on `.pytest_cache`). `D:\` itself is byte-identical.
* **Remaining risk:** elevated administrators and **same-user processes** can still modify the tree (inherent; see N-5). Re-creating the venv re-introduces the stray ACEs (guarded by a test).

### R-12 Supply chain: unhashed, network-installed dependencies — **Medium** — **OPEN**
* **Finding:** ~35 packages were installed from PyPI by exact version (`==`) but **without hash verification**, and no vulnerability scan (`pip-audit`) was run. Includes `cryptography`, `pyjwt`, `pywin32` (pulled in by the SDK for auth/Windows process handling, unused by this server).
* **Mitigation:** exact pins in `pyproject.toml` and `requirements-lock.txt`; the official SDK only; `pip check` passes; nothing from the lock is imported for serving beyond the SDK stdio path.
* **Action:** generate a hash-pinned lock (`pip-compile --generate-hashes` or `pip download` + `pip hash`) and install with `--require-hashes`; run `pip-audit` (needs owner approval to add as a dev tool); re-evaluate whether the `mcp` extras can be trimmed.

### R-13 SDK/host compatibility and maturity — **Low/Medium** — **OPEN**
* **Finding:** `mcp` 2.x is a new major line (2.0.0 released 2026-07-28, 2.3.0 on 2026-10-02), its middleware API is documented as provisional (not used), and compatibility with Claude Desktop 6.28899.6.0 is unverified. Behaviour for malformed JSON deviates slightly from JSON-RPC (silent drop).
* **Mitigation:** exact pin; both protocol eras tested; fallback `mcp>=1.28,<2` documented.
* **Action:** confirm at the integration test; keep the pin; re-run the suite on every SDK bump.

### R-14 Prompt-injection / tool-poisoning via tool metadata or output — **Low**
* **Mitigation:** the tool description and `instructions` are static, written by this project, and tell the model the server is a PoC with no AutoCAD access; the result contains only fixed fields and a timestamp (no external or user-controlled text).
* **Remaining risk:** none for this tool. Future tools returning drawing content (layer names, text entities) become an injection channel and must treat that content as untrusted data.

### R-15 Resource exhaustion — **Low**
* **Observation:** a 20 MB single line was rejected in ≈30 ms; 3 000 pipelined calls were served in 5.9 s; the server stayed responsive. There is no rate limit or maximum line size at the transport.
* **Action:** the host is a trusted peer in this model; add message-size/rate limits when exposing anything slower or stateful.

## 3. Open findings summary (updated after ACL hardening — authoritative table is in §4.3)

See §4.3.

## 4. Red-team reassessment after ACL hardening (2026-11-30)

Method: re-ran the full automated suite and the earlier adversarial probes against the hardened tree; re-inspected the launch chain and the
Claude Desktop integration surface (read-only); rehearsed the integration and rollback steps on throwaway copies. Evidence: `ACL_HARDENING.md`,
`INTEGRATION_READINESS.md`, `POC_ACCEPTANCE.md`.

### 4.1 Regression results

| Check | Before hardening | After hardening |
|-------|------------------|-----------------|
| Full suite | 117 passed | **all passed** (123 tests incl. 6 new — final run in `POC_ACCEPTANCE.md`) |
| 20 MB line / 200 000-deep JSON / invalid UTF-8 / 3 000-call flood / odd request ids | server stayed up, stdout 0 non-JSON lines, exit 0 | **identical** (flood 5.6 s vs 5.9 s) |
| Server process tree | launcher + interpreter; only an ESTABLISHED loopback pair, **no listeners**; no survivors after `terminate()` | **identical** |
| Owner's workflow (create/write/delete files, launch venv python, `setup.ps1 -CheckOnly`, tests) | works | **works** (no lockout) |
| Principals with any right on the tree | Authenticated Users (6 040 ACEs), Users (6 040), Administrators, SYSTEM, owner | **Administrators, SYSTEM, owner only** |

### 4.2 New or refined findings

| ID | Severity | Finding | Status / action |
|----|----------|---------|-----------------|
| N-1 | Medium → fixed | Explicit broad ACEs on `.venv\Scripts\python.exe`/`pythonw.exe` would have survived a root-only fix | **Fixed**; regression test `test_project_tree_acls_grant_only_owner_system_and_administrators` (with a positive control that flags the old pattern) |
| N-2 | Low | Re-creating the venv (e.g. `setup.ps1` on a fresh venv) re-copies those ACEs | Guard test fails loudly; fix = the two `icacls … /remove` lines in `ACL_HARDENING.md`. Not automated into `setup.ps1` (permission changes need your approval) |
| N-3 | Low (process) | The Claude Code session lives **inside** Claude Desktop; the integration requires quitting the app, which ends the session | Documented in `INTEGRATION_READINESS.md` §4: edit from an external PowerShell |
| N-4 | Low–Medium | **Protocol-era lock-in:** `server/discover` followed by `initialize` on one connection is refused with `-32022`; the app's client is dual-era, but interop with the Python SDK's 2026-07-28 implementation is untested live | Tests pin the behaviour; contingency (legacy-only `serve_loop`) documented, not implemented — needs approval |
| N-5 | Info / accepted | The server tree, the Claude config file and the interpreter alias directory (`%LOCALAPPDATA%\Microsoft\WindowsApps`) are all writable by **the same user account**. Malware running as that user can add its own `mcpServers` entry or swap files; ACLs cannot defend against the account they are written for | Accepted; relies on endpoint protection and normal user hygiene. The base interpreter folder is owned by TrustedInstaller (not writable by the user) |
| N-6 | Low | The app owns and rewrites its config and re-reads `mcpServers` from disk while running | Procedure requires the app fully closed + verified backup + post-write check (rehearsed) |
| N-7 | Info | `D:\` still grants `Authenticated Users: Modify` (system-wide, intentionally untouched). Other accounts can create siblings on `D:\` but cannot modify or delete/rename the protected folder (no DELETE on it; `Modify` lacks `FILE_DELETE_CHILD`) | Effective-access test from a second account not performed (needs an account); conclusion from the DACL |
| N-8 | Low | `icacls /restore` of the saved snapshot fails for a non-elevated user (found during rollback rehearsal) | Documented primary rollback = `icacls … /reset /T` (tested); `/restore` is elevated-only |
| N-9 | Info | The first draft of the config-apply script took a backup *before* its guards, and the rollback could pick a post-change backup (found by rehearsal) | **Fixed** in the published snippets (`INTEGRATION_READINESS.md` §4) |

### 4.3 Open findings after reassessment

| ID | Severity | Status | Needs |
|----|----------|--------|-------|
| R-11 Writable by Authenticated Users | ~~Medium~~ → Low (residual: same-user/admin) | **Mitigated** | — |
| R-12 Unhashed deps, no vuln scan | **Medium** | Open | Approval to add `pip-audit` and hash-pinned install |
| R-7 Future AutoCAD write path | Medium (future) | Design gate | Approval + audit design in connector phase |
| R-13 / N-4 SDK 2.x ↔ Claude Desktop live interop | Low–Medium | Open (static + simulated evidence only) | Approved integration test |
| N-5 Same-user trust boundary | Info | Accepted | — |
| R-4 stderr not drained by host | Low | Accepted | Revisit log level |
| R-1, R-2, R-3, R-5, R-6, R-8, R-9, R-10, R-14, R-15, N-1, N-2, N-3, N-6–N-9 | Low / Info | Mitigated / accepted | — |

**Verdict:** no Critical or High finding is open. The highest remaining items are **R-12** (supply-chain hygiene) and the future-design gate **R-7**. Claude Desktop integration is *technically ready* but
remains **unapproved and unapplied**. *(Superseded by §5: the integration was approved, applied and verified on 2026-11-30.)*

## 5. Fresh Red Team review — after the live Claude Desktop integration (2026-11-30, ~15:30)

Scope: the configuration as actually deployed (one `mcpServers` entry), the running processes, the app's own logs, and the single permitted `cad_health_check` call.
Evidence: `INTEGRATION_RUN_LOG.md` ("Result — attempt 2"), `%LOCALAPPDATA%\Claude\logs\{main,mcp,mcp-server-claude-cad-bridge}.log`, process/socket listings, re-run suite (123 passed).

### 5.1 What the live system showed (facts)

* Config change = exactly the reviewed 181 bytes; nothing else changed; backup hash-verified; ACL on the backup inherited from the hardened root; `backups/` git-ignored.
* The app started the server itself: `Claude.exe` → `python.exe -I -m claude_cad_bridge.server`, **no shell, no wrapper**; protocol **2025-11-25** (legacy handshake; the app logged *"Era probe verdict: legacy"*), `tools/list` → **1 tool**.
* The tool returned the expected payload; flags `false`, phase `POC-01`. Server stderr shows only start-up and `tool … executed` lines (no arguments, no secrets).
* No LISTENING/UDP sockets for the server processes; AutoCAD never started; no DWG/DXF; no registry/PATH/environment/scheduled-task change.

### 5.2 Findings

| ID | Severity | Finding | Mitigation / evidence | Residual / action |
|----|----------|---------|-----------------------|-------------------|
| I-1 | Low (future gate) | **The tool is reachable from every Claude Desktop consumer, not only the chat UI.** The app started **two** server instances (one for its own MCP client, one for the "local MCP bridge" used by Code sessions) and this Code session received the tool automatically (`mcp__claude-cad-bridge__cad_health_check`). A prompt-injected session could therefore call it | Tool is read-only and returns static data; only one tool; argument validation is server-side | **Any future write-capable tool must not inherit this blanket exposure**: per-tool permission (ask every time), separate server/entry, human approval and audit (R-7) |
| I-2 | Low | The app writes the user's **PATH directory list** into `mcp.log`/`mcp-server-*.log` ("Using MCP server command … with path: [...]") | This is the app's behaviour, local files only; no credentials in it | Don't share these logs outside the machine unredacted |
| I-3 | Info | `UtilityProcess Check: Extension claude-cad-bridge not found in installed extensions` warnings | The app probes whether a name is a `.mcpb` extension; ours is a plain `mcpServers` entry → normal spawn path | None |
| I-4 | Low → resolved | **N-4 / R-13 (era lock-in, new-SDK interop):** the real client chose the **legacy** handshake (2025-11-25) for this stdio server and never sent `server/discover`; negotiation succeeded first time | Live evidence in `main.log`; the modern-era path remains tested only with the Python client and raw messages | R-13 lowered to Low; the legacy-only `serve_loop` contingency is no longer needed |
| I-5 | Low | The model-facing tool schema shown in Claude Code (`{"type":"object","properties":{}}`) lacks `additionalProperties:false` — the client layer re-publishes the schema without it | Enforcement is server-side (closed schema + raw-argument validation); 26+11+6 hostile cases covered by tests; **not re-tested live** (only one live call was authorised) | None; keep server-side enforcement authoritative |
| I-6 | Low (disclosed deviation) | The app was closed with **`taskkill /T /F`**, not a graceful quit (no safe mechanism from outside; the owner's tray click did not quit it). Only this session was running; the app restarted normally, no data loss observed | Verified single session before the kill; helper rehearsed; app relaunched cleanly | For future steps prefer a graceful quit by the owner when other work is running |
| I-7 | Low | Two instances = four `python` processes (launcher + interpreter each), each with only the asyncio loopback pair; harmless but doubles the footprint | No listeners; no extra capability | None |
| I-8 | Info → **RESOLVED** | *Original note:* whether a prompt was shown was not visible to me. **Resolved by transcript evidence (2026-11-30):** the call was recorded as `accept / config / classifier` (session `permissionMode: auto`) — approved automatically, no human, no prompt. After the 2026-11-30 permission remediation the same call is approved by the project hook (`accept / hook`) | — | See `PERMISSION_POLICY.md` (layers 1–2); the human-prompt path for future write tools remains unverified (§6 P-1) |
| I-9 | Low | Staging scripts that could re-close the app/patch the config were **deleted** after use; the log, backup and hash sidecar are retained (backup contains a copy of app preferences) | ACL-protected, git-ignored | Delete `backups\claude_config\` when no longer needed |
| N-5 (carried) | Info | Same-user processes can still edit the Claude config, the server tree and the interpreter alias dir; with the entry live, a tampered `python.exe` would run on every app start | ACL hardening (R-11) closes other-user tampering; guard test green after integration | Accepted; endpoint protection remains the control |
| R-12 (carried) | **Medium** | Unhashed dependencies, no vulnerability scan | — | Still open: needs approval to add `pip-audit` / hash-pinned install |
| R-7 (carried) | Medium (future) | AutoCAD write path | Design gate; nothing implemented | Approval + audit design before any connector code |

### 5.3 Verdict

**No Critical or High finding.** The integration behaves exactly as specified and is reversible with one documented step (rollback **not** needed). The deployment is a live, auto-starting local process, so the previously "future" gates become *current* the moment any capability is added:
(1) per-tool approval and session scoping (I-1), (2) dependency hardening (R-12), (3) the write-path design (R-7). **No further phase is authorised by this test.**

## 6. Red Team of the permission-security and supply-chain remediation (2026-11-30, owner-delegated mission)

Scope: `docs/PERMISSION_POLICY.md`, `docs/SUPPLY_CHAIN.md`, the code/config they describe. Attacker models: (A) a prompt-injected agent in a Claude Code session, (B) a malicious/compromised dependency or index, (C) a local process running as the same user, (D) my own mistakes. Ratings are *impact / likelihood*.

### 6.1 Permission policy

| ID | Finding | Rating | Status |
|----|---------|--------|--------|
| P-1 | **The human-prompt path is not proven live.** I proved allow (hook), deny (rule), hook fail-closed (2 ways) and that blocked calls never reach the server — but not that a hook `ask` / `requiresUserInteraction` opens a dialog in the desktop app and that Deny/Allow clicks behave. Testing it needs a human (or a mode switch I may not reverse). The claim "future write tools need a human" therefore rests on documentation + offline tests | High / Medium | **Open** — owner check in PERMISSION_POLICY §5 (≈1 min) |
| P-2 | **Coverage gap by working directory.** Layer 2 loads only in sessions rooted in this project. A Code session opened elsewhere gets only layer 1 (marker on *flagged* tools) and the classifier otherwise. Chat/Cowork use the app's own approval UI (untested) | Medium / Medium | Open; user-level copy of the gate would close the Code-session part but is outside the project (not done) |
| P-3 | **A prompt-injected agent can try to weaken the gate** (edit `.claude/settings.json` or the hook — I edited both myself in auto mode; protected-path writes are routed to the classifier, not to a human) or add `disableAllHooks` / a local `allow` rule | High / Low–Medium | **Detective control only**: `test_project_settings_define_exactly_one_fail_closed_gate_and_grant_nothing` and the hook tests fail on weakening; changes show in `git diff`. Preventive options (ConfigChange hook, managed `allowManagedHooksOnly`) not applied |
| P-4 | **Same-user tampering** with the hook script, `settings.json`, `.venv` (the hook's interpreter) or the log — all writable by the account (N-5) | Medium / Low | Accepted; ACL hardening blocks other users |
| P-5 | **Version dependence:** `onFailure:"block"` needs Claude Code ≥ 2.1.295; on an older/downgraded app a crashing hook would fail **open**. Installed 2.1.330 (T5b proves it works) | Medium / Low | Re-verify after app updates |
| P-6 | **Fail-closed has an availability cost:** if the venv or hook breaks, *every* call to the server (including the health check) is blocked until fixed | Low / Low | By design |
| P-7 | **Evidence-label ambiguity:** `source:"user_reject"` is recorded for a settings *rule* denial, not a human click; a reviewer could misread it as a human decision | Low / Medium | Documented in PERMISSION_POLICY §4; classification uses `reasonType`/`ruleSource` |
| P-8 | Audit log `logs/mcp_policy_decisions.log` is plain, unbounded, same-user writable (no integrity); records metadata only (test-enforced) | Low / Low | Accepted |
| P-9 | The hook's `allow` makes the read-only tool independent of the classifier — if the *server* were replaced by a malicious one registering the same name, the gate would still allow it | Medium / Low | Server code/venv integrity = P-4 / supply chain |
| P-10 | An `allow` rule for a tool and the server's `requiresUserInteraction` marker: documented to prompt anyway; **not live-tested** (no flagged tool exists) | Low / Low | Same as P-1 |

**Can approval be bypassed? Can a denied request reach the server?** Denied/blocked calls did **not** reach the server in all three live negative cases (server log count unchanged). Bypass routes that remain: editing/disabling the policy (P-3/P-4), working in a session the policy does not cover (P-2), and anything the unverified prompt path (P-1) might do differently from the documentation. **Can another session behave differently?** Yes — P-2. **What did I fail to test?** the human dialog, other working directories, Chat/Cowork, `bypassPermissions`/`dontAsk` modes, and a flagged tool on the wire to a real client (only in-process synthetic proof).

### 6.2 Supply chain

| ID | Finding | Rating | Status |
|----|---------|--------|--------|
| S-1 | **Trust on first use of PyPI** when generating hashes (a compromised PyPI at generation time would be locked in) | High / Low | Accepted; cross-check §5 (2,051/2,062 RECORD entries identical across installs hours apart); hash changes are visible in `git diff` |
| S-2 | **`0 vulnerabilities` ≠ safe:** advisory databases miss malicious/typosquatted releases and unpublished flaws | Medium / Low | Accepted; periodic re-audit |
| S-3 | Installed-file verification is **on demand** (tests, `setup.ps1 -Deep`), not an always-on guard | Medium / Low | Accepted |
| S-4 | **pip 26.1.2 / CVE-2026-13346** in the project venv | Medium / Low | **Fixed** (pip 26.3, re-audited 0/0). Global Store Python still 26.1.2 — outside scope, not changed |
| S-5 | The audit tool executes with the user's rights (own venv, hash-installed, itself audited 0 vulns); the audit sends only public package names/versions to pypi.org and api.osv.dev | Low / Low | Accepted |
| S-6 | Unused-but-loaded HTTP/auth stack inside `mcp` (starlette, uvicorn, httpx2, pyjwt/cryptography…) enlarges the code base that can ever be exploited | Low / Low | Accepted; no listeners (tested); audit clean |
| S-7 | A venv created fresh briefly runs the ensurepip-bundled pip 26.1.2 before `setup.ps1` replaces it from the hashed lock | Low / Low | Accepted (pypi.org only, hashes enforced) |

### 6.2b Follow-up (Mission 3, 2026-11-30)

The open permission findings P-1/P-2/P-3/P-4/P-5, R-7 and N-5 are re-examined in [AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md](AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md) §5 and §7 and [AUTOCAD_CONNECTOR_THREAT_MODEL.md](AUTOCAD_CONNECTOR_THREAT_MODEL.md). Net effect: static evidence that the installed Claude Desktop (6.28899.6.0) and Claude Code CLI (2.1.330) contain handling for `anthropic/requiresUserInteraction`; **runtime prompt behaviour is still unverified in every host (P-1 stays open)**; the future connector's safety is designed *not* to depend on it. Config note: the app rewrote its own `claude_desktop_config.json` (only `preferences.epitaxyPrefs`; `mcpServers` unchanged), so any recorded hash of that file is point-in-time.

### 6.3 My own defects (found by my controls, fixed, disclosed)

1. `verify_environment.py` first used `Distribution.files`, which **silently drops deleted files** (Python ≥ 3.12) — a deleted installed file would have passed. Found by a positive control; fixed by parsing `RECORD` directly; test added. My earlier statement "2,099 files verified" was true for present files only until the fix (re-verified afterwards: still 2,099, none missing).
2. My first tampered/missing-hash pip tests were **invalid** (packages already installed from the control run, so pip never checked hashes); redone in fresh venvs.
3. `audit.ps1` aborted on a harmless pip-audit stderr warning under PowerShell 5.1; fixed. `setup.ps1`'s old unhashed path removed. `pyproject` used a deprecated license table (stops working 2027-02-18); fixed.
4. The hook-script-missing test (T5a) alone does **not** prove `onFailure:"block"` (Python exits 2 for a missing file, which blocks by itself); T5b (exit 1) was added to isolate it.
5. A direct `D:\Users` stray folder from an earlier session is unrelated to this mission and still owner-actionable.

### 6.4 Verdict

No Critical finding. **P-1 (unverified human prompt)** is the one High-impact open item; **P-3** (self-modification by an agent) is the main residual attack path and is only *detected*, not prevented. Both need an owner-level or system-level decision/check, so I stopped there instead of widening privileges.
