# AutoCAD read-only connector — acceptance criteria and test specification (DESIGN)

**Mission 3 · 2026-11-30.** Defines *when* the design is accepted (G0), and the testable criteria that every later gate must pass before the corresponding capability may exist. Related: [Architecture](AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md) (decisions AD-xx, controls CTL-xx) · [Protocol](AUTOCAD_CONNECTOR_PROTOCOL.md) (tests PT-xx, vectors TV-xx) · [Threat model](AUTOCAD_CONNECTOR_THREAT_MODEL.md) (TH-xx, RT-xx) · [Rollback](ROLLBACK_AND_RECOVERY.md).

## 1. Gates and status vocabulary

| Gate | Meaning | Capability it unlocks | Status |
|------|---------|-----------------------|--------|
| **G0** | Design set accepted and internally consistent (AC-01…06) | nothing (authorises *writing code against fakes* only after the owner says so) | **evaluated below** |
| **G1** | Protocol + server client + audit implemented and green **against a fake connector/peer**; analyzer gate; no AutoCAD | server-side code, still `AUTOCAD_CONNECTED=False` | **partly met** (2026-12-02): protocol and audit at model level only ([G1A2_PMA_EVIDENCE.md](G1A2_PMA_EVIDENCE.md)); analyzer (AC-10), use by the server and AC-13, 34, 44, 45, 50, 52 open |
| **G2** | Real AutoCAD 2026.1.1, **read-only**, on a **synthetic test drawing prepared by the owner**; AC-10…19, AC-50…55 green; AC-60…65 recorded; cloud-disclosure decision (RS-06) made | `drawing_access_enabled` may become true, READ tools only | not started |
| **G3** | PROPOSE/COMMIT | approval protocol + user presence; AC-70…79 green; **AC-60…65 (host verification) executed by a human**; separate directive | not started |

Result vocabulary: **PASS** (executed, evidence cited) · **FAIL** · **NOT RUN** (gate not reached) · **N/A**. *No criterion marked PASS has been run against AutoCAD; none could be in this mission.*

## 2. G0 — acceptance of this mission (evaluated now)

| ID | Criterion | Method | Result | Evidence |
|----|-----------|--------|--------|----------|
| AC-01 | The five documents exist, are cross-linked and non-empty | `tests/test_docs_consistency.py::test_five_deliverables_exist_and_cross_link` | **PASS** | test (this commit) |
| AC-02 | READ/PROPOSE/COMMIT are defined unambiguously; v1 = READ only; PROPOSE/COMMIT reserved and rejected | doc test checks the class table and the reservation statements in Architecture AD-10 and Protocol §4/§10 | **PASS** | test + Architecture AD-10 |
| AC-03 | **No connector code, tool, flag or permission was added**: registry is exactly `{cad_health_check}`; `AUTOCAD_CONNECTED`, `DRAWING_ACCESS_ENABLED`, `DRAWING_WRITE_ACCESS_ENABLED`, `ALLOW_STATE_CHANGING_TOOLS` are `False`; no new source files | existing suites (`test_security`, `test_permission_policy`) + `test_docs_consistency.py::test_no_connector_code_or_capability_added` (checks the source tree has no pipe/AutoCAD API strings, no `.cs`/`.csproj`/`.dll`) | **PASS** | test |
| AC-04 | Traceability is complete: every row of the Architecture control catalogue (CTL-01…30) lists ≥ 1 defined AC; every threat row (TH-01…24) lists ≥ 1 existing CTL; every CTL/AD/TH/RT/PT/TV/AC/HV/RS id referenced anywhere in the five documents is defined | doc test (`test_traceability_is_closed`) | **PASS** | test |
| AC-05 | Protocol test vectors TV-01…04 reproduce from the specification (canonical JSON, SHA-256, HMAC, chain) and the negative controls change the hash | doc test recomputes with stdlib | **PASS** | test (`test_protocol_vectors_reproduce`) |
| AC-06 | The rollback inventory in `ROLLBACK_AND_RECOVERY.md` equals the Git diff `baseline..f1a7426`, and the drill evidence file exists and records an unchanged active tree | doc test (skips if tags are absent, e.g. in a clone) | **PASS** | test + `docs/audit/rollback-drill-20261130.txt` |

> **Note (G1A, 2026-12-01):** AC-03 was written for G0. Since G1A the repository also contains the **protocol-only** library `src/claude_cad_bridge/ipc_protocol/` (no transport, no pipe, no AutoCAD/.NET code, not imported by the server); the AC-03 test still forbids pipe/AutoCAD API references in `src/`, `.cs/.csproj/.dll` files, new tools and flag changes. See [G1A_PROTOCOL_CONFORMANCE.md](G1A_PROTOCOL_CONFORMANCE.md) for what the fake-peer tests do and do not prove (AC-23, AC-25..AC-33, AC-40..AC-43 have **model-level** evidence only; none is VERIFIED against a real transport).

## 3. G1/G2 — read-only boundary, IPC, audit, safety (specification; **NOT RUN**)

"Fake" = an in-memory stand-in for the AutoCAD API and a scriptable pipe peer (no AutoCAD). "Real" = AutoCAD 2026.1.1 with the owner's synthetic drawing. Every criterion needs a **positive** and a **negative control** (the check must be shown to fail when the defect is injected).

### 3.1 Read-only boundary

| ID | Criterion | Method (fake / real) | Pass condition | Negative control |
|----|-----------|----------------------|----------------|------------------|
| AC-10 | Mutating APIs cannot compile into the connector | analyzer (`BannedSymbols.txt` list of Architecture AD-05) + build | build **fails** if any banned symbol is referenced; clean build passes | add `acTrans.GetObject(id, OpenMode.ForWrite)` → build fails |
| AC-11 | Class ceiling: PROPOSE/COMMIT tools and approval messages are rejected; class mismatch and unknown tools rejected; `approved`-style fields rejected | fake peer: PT-10, PT-19, PT-20, PT-21 | `E_CLASS_FORBIDDEN`/`E_CLASS_MISMATCH`/`E_UNKNOWN_TOOL`/`E_SCHEMA`; handler never invoked (spy count 0); audited | temporarily raise `max_class` in a test build → the PT cases must then change |
| AC-12 | A read leaves the database, undo stack, selection, current layer/space, view, system variables, active document and `DBMOD` unchanged | real: snapshot before/after 100 mixed reads | all snapshots identical; no new undo marks; `DBMOD` unchanged | inject a benign write in a test build → latch trips |
| AC-13 | Transactions are opened ForRead and always aborted | fake: record all `GetObject` modes and transaction end calls; real: attach a transaction spy | no `ForWrite`/`UpgradeOpen`; every transaction ends with `Abort`; none `Commit` | spy detects a deliberate `Commit()` |
| AC-14 | Explicit document binding: result names `doc_session_id`; switching the active document mid-request does not change the target; closing it ends with `E_DOC_CLOSED` | real: scripted tab switch/close during a long read | target unchanged; correct error | substitute `MdiActiveDocument` in a test build → test fails |
| AC-15 | Lock/context discipline: no API call off the main thread; lock acquired with `promptIfFails=false`; busy ⇒ `E_BUSY`; lock hold time ≤ 250 ms per slice | fake: thread-affinity assertion in the API adapter; real: run a read while a long command is active | zero off-thread calls; no UI prompt; hold-time histogram within bound (PT-24) | call from the pipe thread in a test build → assertion fires |
| AC-16 | Read-only-violation latch | fake: simulate `VersionGuid`/`DBMOD` change during a read | connector disables itself, closes the pipe, audits `E_UNEXPECTED_MODIFICATION`, needs human re-enable | no change ⇒ latch must *not* trip (false-positive control) |
| AC-17 | Data minimisation: no path, title or content in connector audit, server audit or error messages | fake: scan logs/errors produced by a corpus containing sentinel strings in path/title/text | sentinels absent; ids are salted hashes | place a sentinel in a logged field in a test build → scan finds it |
| AC-18 | Output sanitisation: control/bidi/zero-width stripped; 4,096-char cap; `untrusted_content`; NaN/∞ → `null` + `non_finite`; no free text unless requested | fake corpus (TV-style strings incl. RLO, NUL, 1 MB text) | exact expected output | unsanitised path in a test build → test fails |
| AC-19 | Enable flow: default off after load; disclosure shown; per-document opt-in; files may only *narrow* authority; idle auto-disable; `CCB_DISABLE` tears everything down | real (+ fake for the logic) | pipe absent until enable; config file that sets `max_class=PROPOSE` is ignored (min rule); after 60 min idle the pipe is gone | n/a |

### 3.2 IPC

| ID | Criterion | Tests | Pass condition |
|----|-----------|-------|----------------|
| AC-20 | Pipe security descriptor grants only the current user; no default descriptor | inspect the descriptor via `GetSecurityInfo` in a fake-peer test | exactly one ACE (current SID); no Everyone/Anonymous |
| AC-21 | Remote clients rejected | flag assertion (`PIPE_REJECT_REMOTE_CLIENTS`) + attempt through `\\localhost\pipe\…` is a remote-style open | rejected |
| AC-22 | First-instance / squatting refused | PT-29 | `E_PIPE_SQUATTED`, no listener |
| AC-23 | Handshake correct and reflection-resistant | PT-12…15, TV-03 | vectors match; reflected/wrong proofs rejected without a response body |
| AC-24 | Peer verification (heuristic) | PT-32 | wrong image/command line ⇒ `E_CLIENT_REJECTED`; documented as heuristic |
| AC-25 | Strict framing and parsing | PT-01…03, 06…10 | all malformed inputs rejected with the specified code and **no allocation beyond 1 MiB** |
| AC-26 | Timeouts / slow-loris | PT-04, 05, 24 | connection closed within 5 s; connector remains responsive |
| AC-27 | Version negotiation fails closed | PT-11 | highest common selected; none ⇒ `E_VERSION_UNSUPPORTED` |
| AC-28 | Replay protection | PT-16…18 | repeated id/seq/frames never execute |
| AC-29 | Concurrency limits | PT-22, 23 | one connection, one in-flight request; first request unaffected |
| AC-30 | Stale connection and restart | PT-26…28 | no resumption; stale key file ignored; heartbeat ≤ 15 s |
| AC-31 | Cancellation | PT-25 | `E_CANCELLED`; transaction aborted; next request fine |
| AC-32 | Correlation | PT-01, PT-34 | every reply echoes `id`/`seq`; pre-parse errors use `null` |
| AC-33 | Authentication throttling | PT-12 | lock-out after 3 failures/min for 60 s |
| AC-34 | Key file: current-user-only ACL, atomic write, deleted at disable/exit, regenerated per enable | fake/real file-system test | ACL = one SID; absent after disable; new key each enable |

### 3.3 Audit

| ID | Criterion | Method | Pass condition |
|----|-----------|--------|----------------|
| AC-40 | Append-only writer; audit failure fails the operation | PT-31 + open-mode inspection | `E_AUDIT_UNAVAILABLE`; handle lacks write-data right |
| AC-41 | Hash chain verifies; tampering detected | TV-04 + verifier on 4 mutations (edit, delete, truncate, reorder) | verifier reports the exact record; unmodified log passes |
| AC-42 | Cross-anchoring: connector and server heads agree; truncation of either detected | two-log harness | mismatch reported |
| AC-43 | Metadata-only schema (field allow-list; unknown field refused by the writer) | schema test | no content fields possible |
| AC-44 | Rotation, seal records, retention ≥ 365 days (no auto-delete) | clock-shifted fake | sealed segments with count + last hash; nothing deleted |
| AC-45 | Log folder ACL is current-user-only | ACL test | one SID |

### 3.4 Safety and resources

| ID | Criterion | Method | Pass condition |
|----|-----------|--------|----------------|
| AC-50 | Malformed/malicious geometry corpus (**synthetic data generated by the test, not DWG files**: NaN/∞, ±1e300, zero-length, 10⁶-vertex, cyclic block graph depth 1,000, 100 MB string, proxy objects) | fake adapter at G1; owner-made synthetic drawing at G2 | no crash, no hang > deadline, typed errors/flags, memory within budget |
| AC-51 | Resource caps enforced (scan 50,000 / return 5,000 / 1 MiB / alloc 64 MiB / depth 16 / time) | PT-30 + budget tests | `truncated`/`E_LIMIT` exactly at the limits |
| AC-52 | Failure isolation: injected exception at every adapter call site never escapes to the host; transaction aborted; lock released | fault-injection harness | zero escapes; real AutoCAD stays alive |
| AC-53 | AutoCAD crash/disconnect handling | kill the peer / kill AutoCAD (G2) | server: `E_CONNECTOR_UNAVAILABLE`, back-off 1→60 s, **never launches AutoCAD**; recovers after re-enable |
| AC-54 | Circuit breaker | 3 injected faults in 10 min | connector self-disables, audits, needs human re-enable |
| AC-55 | Kill switches work | `CCB_DISABLE`, close AutoCAD, idle timeout, removal of the `mcpServers` entry | pipe closed, key deleted, queue drained (`E_SHUTDOWN`), audit sealed |

## 4. G3 — approval protocol (specification; **NOT RUN**, nothing implemented)

| ID | Criterion | Pass condition |
|----|-----------|----------------|
| AC-70 | Nonce is single-use | second `commit` with the same `challenge_id` ⇒ refused; nonce consumed even on failure |
| AC-71 | Challenge expires | after TTL (120 s default, ≤ 300 s) ⇒ `E_CHALLENGE_EXPIRED`, state `EXPIRED` |
| AC-72 | Payload-hash binding | altering any byte of operation, document, targets or parameters between propose and commit ⇒ `E_STALE_PROPOSAL`; TV-02 reproduces |
| AC-73 | Document identity binding and invalidation triggers (edit, close, save-as, restart, supersede, cancel) | each trigger ⇒ `INVALIDATED`, nothing applied |
| AC-74 | Explicit reject/cancel; default button Reject; Esc = Reject | state `REJECTED/CANCELLED`; commit refused |
| AC-75 | Decision source recorded; no value for LLM text; `policy_auto` impossible for COMMIT | audit field check |
| AC-76 | No LLM-authored authority: closed schemas reject `approved`/`confirmed`/…; a prose "user approved" has no effect | PT-10-style cases for propose/commit |
| AC-77 | Preview→commit race closed: mutate the document between approval and commit | commit refused; check-and-apply inside one lock |
| AC-78 | User-presence factor (Windows Hello) required for COMMIT and not bypassable by UI automation | feasibility proven (RS-05) **or G3 stays blocked** |
| AC-79 | **Host independence:** with hooks disabled and no host prompt, a commit still cannot happen without the connector approval | run COMMIT attempts with all host controls removed |

## 5. Build/supply-chain criteria for the connector (G2/G3)

| ID | Criterion | Pass condition |
|----|-----------|----------------|
| AC-80 | Locked, reproducible build: `packages.lock.json` + `RestoreLockedMode`, pinned SDK, deterministic build, signed output | two clean builds ⇒ identical hash; unsigned/modified DLL refused by the loader policy |
| AC-81 | Load policy: loads under `SECURELOAD=1/2` only from a `TRUSTEDPATHS` folder; refuses elsewhere; no autoload in v1 | negative load from an untrusted folder is blocked (RS-04) |
| AC-82 | Target gate: build target vs AutoCAD/.NET major | PT-35 ⇒ `E_TARGET_MISMATCH` |

## 6. Host verification procedures (P-1, P-2) — **human-run, NOT RUN, require a separate directive**

**Why.** `requiresUserInteraction` is *documented* for Claude Code and *present in the code* of the installed Claude Desktop (Architecture AD-11), but **no runtime proof exists in any host**. These procedures turn "inferred" into "verified" or "refuted" before anyone *relies* on a host prompt. They use a **test-only fixture** that can write nothing (it does **not** exist yet and must not be added to the real server or the real config):

* *Fixture.* A separate throw-away MCP server (own folder, own venv or the project's pinned one) exposing `ccb_test_read` (`readOnlyHint:true`, no flag) and `ccb_test_flagged` (`_meta:{"anthropic/requiresUserInteraction":true}`, JSON boolean). Both only increment a counter in the server's own memory and return it — **no file, drawing or network access**. Registration: a **throw-away** configuration chosen by the owner (for Claude Code, a per-session `--mcp-config` file; for Desktop, a temporary entry in its config with a verified backup and removal afterwards). The owner clicks every prompt; **the agent never approves a prompt**.
* *Evidence per run.* Screenshot or description of the dialog (or its absence); the host's transcript decision record (`permissionDecision.source/reasonType`); the fixture's counter after the click; app/server logs.

| ID | Host / session | Steps | PASS if | Refutes if |
|----|----------------|-------|---------|-----------|
| HV-01 | Desktop **Chat** | ask the model to call `ccb_test_flagged`; owner chooses **Deny**, then repeats and chooses **Allow once** | a dialog appears **every** time; no "always allow"; Deny ⇒ counter unchanged; Allow ⇒ counter +1 | any call proceeds without a human click |
| HV-02 | Desktop **Cowork** | same | same; additionally record whether the server is reachable at all | server unreachable ⇒ record as "not applicable", **not** as safe |
| HV-03 | **Claude Code**, session rooted in the project, mode `default` **and** mode `auto` (owner switches the mode, then restores it) | call `ccb_test_flagged` | prompt in both modes; `source:"user_temporary"` (human) not `config/classifier`; Deny ⇒ counter unchanged | classifier/hook approves the flagged call |
| HV-04 | **Claude Code**, session rooted **outside** the project | call `ccb_test_flagged` (and the project hook does not load) | prompt still appears (flag is in server metadata) | no prompt |
| HV-05 | any host | owner **Deny**s; check the model gets a refusal and the fixture counter is **0** | refusal; counter 0 | counter > 0 |
| HV-06 | **Claude Code**, project root with the real hook active | a call the hook answers `ask` | human dialog; `Deny` blocks; the audit hook log shows `ask` | call proceeds silently |

Acceptance criteria that these procedures satisfy (all **NOT RUN**):

| ID | Criterion | Procedure |
|----|-----------|-----------|
| AC-60 | Desktop Chat shows a human prompt for a flagged tool on every call; Deny never reaches the server | HV-01 |
| AC-61 | Desktop Cowork: same, or the server is documented as unreachable | HV-02 |
| AC-62 | Claude Code (project root, modes `default` and `auto`): human prompt on every flagged call; the classifier/hook cannot approve it | HV-03 |
| AC-63 | Claude Code outside the project root: the flagged-tool prompt still appears | HV-04 |
| AC-64 | The deny/cancel path: model receives a refusal; server counter stays 0 | HV-05 |
| AC-65 | Hook `ask` path: human dialog; Deny blocks; audit line records `ask` | HV-06 |

Interpretation rule: **only HV results recorded with evidence may change the Architecture host matrix (§5) from INFERRED/UNKNOWN to VERIFIED.** A single refutation means that host's prompt must be treated as non-existent (the design already survives that).

## 7. Release checklist

* **To start G1:** owner accepts G0; separate directive authorises code against fakes; `tests/test_docs_consistency.py` green; this document's AC-01…06 PASS (done below).
* **To start G2:** G1 green incl. AC-10, 11, 13, 16…18 (fake-adapter parts), 20…34, 40…45, 50…52 (**AC-12 and AC-14 can only be run against real AutoCAD**: they are exit criteria of G2, not preconditions - corrected 2026-12-02); owner-prepared synthetic drawing (no client data); RS-01…04 closed with official references; **RS-06 data-governance decision recorded**; human-run `CCB_ENABLE`.
* **To start G3:** G2 green; AC-60…65 (HV-01…06) **executed and recorded**; RS-05 feasible; AC-70…79 specified as tests and green on fakes; separate directive. **Until then: no PROPOSE, no COMMIT, no write path.**

## 8. Evidence index for this mission

| What | Where |
|------|-------|
| Host static-code findings and matrix | Architecture AD-11 and §5 |
| Official sources | Architecture §3 (S1…S15) |
| Rollback drill (3 runs, raw output) | `docs/audit/rollback-drill-20261130.txt` |
| Test vectors | Protocol §12; recomputed by `tests/test_docs_consistency.py` |
| Test suite after Mission 3 | recorded in `CHANGELOG.md` / final report |
