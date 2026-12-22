# AutoCAD connector — IPC protocol `CCB-IPC/3` between the MCP server and the connector (DESIGN, with test vectors)

**Mission 3 · 2026-11-30 · amended 2026-12-01 (KG-1: transcript-bound handshake, owner decisions D1–D4; G1A.2: per-message authentication, §14 = Annex N) · normative specification; a Python reference model exists (G1A / G1A.1 / G1A.2) but no transport.** The words MUST, MUST NOT, SHOULD follow RFC 2119. Architecture and rationale: [AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md](AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md) (decision IDs AD-xx, controls CTL-xx). Threats: [AUTOCAD_CONNECTOR_THREAT_MODEL.md](AUTOCAD_CONNECTOR_THREAT_MODEL.md). Tests that reference this document: [AUTOCAD_READ_ONLY_ACCEPTANCE.md](AUTOCAD_READ_ONLY_ACCEPTANCE.md).

> **G1A / G1A.1 / G1A.2 (2026-12-01):** a Python reference model of this protocol and its fake-peer conformance tests exist in `src/claude_cad_bridge/ipc_protocol/` and `tests/test_protocol_*.py` (no transport, no pipe, no AutoCAD). G1A.1 amended this text from `CCB-IPC/1` to `CCB-IPC/2` (handshake proofs bind the canonical `hello` and `hello_ack`; version 1 withdrawn). **G1A.2 amends it to `CCB-IPC/3`: after the handshake every frame carries a 32-byte HMAC tag under a per-direction session key (magic `CCB3`), the receiver is lazy so the verdict cannot depend on chunking, nothing is sent after a fatal error, and `shutdown` is a two-way half-close with defined outcomes for every request; version 2 is withdrawn.** The normative text of the new mechanism is **§14 (Annex N)**; §§1–13 are updated to agree with it. The G1A.2 text is a Python reference model only: **it is not frozen (PF-01), it has not been independently verified from the amended text (IP-01 run 2 is parked), and no transport or .NET implementation exists.** Amendment records: [G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md](G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md), [G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md](G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md) (design and the IP-01 / PF-01 gates), [G1A2_PMA_R2_DECISION_SHEET_01.md](G1A2_PMA_R2_DECISION_SHEET_01.md), [G1A2_AUTHORISATION_AND_DECISIONS.md](G1A2_AUTHORISATION_AND_DECISIONS.md). Evidence: [G1A2_PMA_EVIDENCE.md](G1A2_PMA_EVIDENCE.md) (living), [G1A1_KG1_AMENDMENT_EVIDENCE.md](G1A1_KG1_AMENDMENT_EVIDENCE.md) and [G1A_PROTOCOL_CONFORMANCE.md](G1A_PROTOCOL_CONFORMANCE.md) (historical).

Roles: the **client** is the Python MCP server process; the **connector** (server end of the pipe) runs inside AutoCAD. The LLM host never speaks this protocol.

## 1. Transport

| Item | Rule |
|------|------|
| Mechanism | Windows named pipe, **byte mode**, duplex, **one instance** (`nMaxInstances=1`), one connection at a time |
| Creation (connector) | `FILE_FLAG_FIRST_PIPE_INSTANCE` (a squatter makes creation fail → `E_PIPE_SQUATTED`, audited, connector stays disabled) · `PIPE_REJECT_REMOTE_CLIENTS` · explicit DACL: **current-user SID only** (`ReadWrite`+`Synchronize`; **no** `CreateNewInstance` for anyone else); the default descriptor (read for Everyone/Anonymous) MUST NOT be used (CreateNamedPipe/Named-Pipe-Security docs) · .NET: `PipeOptions.CurrentUserOnly | FirstPipeInstance | Asynchronous` |
| Name | `\\.\pipe\ccb-v3-<16 hex>` where `<16 hex>` = first 16 hex chars of `SHA-256(user_sid ‖ run_nonce)`; random per `CCB_ENABLE`; the name is **not** a secret (same-user processes can enumerate pipes) |
| Discovery | `%LOCALAPPDATA%\ClaudeCADBridge\run\connection.json`, current-user-only ACL, written atomically at `CCB_ENABLE`, deleted at `CCB_DISABLE`/exit: `{"build":…,"key_b64u":<32 B>,"pid":<acad pid>,"pipe":…,"started_utc":…,"v":3}`. A client MUST ignore the file if `pid` is not alive **or** its process start time ≠ `started_utc` (stale file after a crash), if `"v"` is not the integer 3, if the endpoint is not `ccb-v3-…`, or if `key_b64u` fails the K-2 sanity filter (not 32 canonical bytes, or a constant byte pattern). The lifecycle of the key `K` (generation, storage, rotation, exposure) is §14 N-3. |
| Client open | `CreateFile` with `SECURITY_SQOS_PRESENT \| SECURITY_ANONYMOUS` so the connector cannot impersonate the client's token; client MUST verify the server PID (§3.2) before sending anything. |
| Client identity (connector side) | `GetNamedPipeClientProcessId` → image path/publisher check (heuristic, §3.2). |

## 2. Framing

```
handshake frame (hello, hello_ack, auth, auth_ok only - UNTAGGED)          tagged frame (every other frame - after the latch)
offset 0   4 bytes  magic    ASCII "CCB3"  (0x43 0x43 0x42 0x33)             offset 0     4 bytes   magic    "CCB3"
offset 4   4 bytes  length   N, unsigned big-endian, payload bytes only       offset 4     4 bytes   length   N (excludes header and tag)
offset 8   N bytes  payload  UTF-8, one canonical-JSON object (§5)            offset 8     N bytes   payload
total      8 + N                                                              offset 8+N   32 bytes  tag      HMAC-SHA-256(K_dir, "CCB3-FRAME" 00 | u64(counter) | u32(N) | payload)
                                                                              total        40 + N
```

The counter is **not transmitted**: it is the receiver's own count of authenticated frames in that direction (0 at the latch). The exact rules (F-1 … F-8), the receiver's order of verdicts (N-7) and the stream receiver `RX` (N-8) are §14.

| ID | Limit / rule | Value | Violation → |
|----|--------------|-------|-------------|
| L-01 | magic must match, checked **incrementally** (the first differing byte ends it; `CC` then end of stream is merely incomplete) | exact `CCB3` | `E_BAD_FRAME`, **close, nothing sent** |
| L-02 | max payload | handshake frames **4,096** bytes; tagged frames `limits.max_frame` (default **1,048,576**), the tag is not counted | `E_FRAME_TOO_LARGE`, close — decided **from the 8-byte header, before any body byte is stored** |
| L-03 | hard ceiling (never exceeded even if configured; the clamp is the first line of the receiver) | 4,194,304 bytes | same |
| L-04 | the whole frame - header, payload **and tag** - must arrive within | 5 s of its first byte | `E_BAD_FRAME` (timeout), close |
| L-05 | handshake must complete within | 5 s of connect | close (no reply) |
| L-06 | JSON nesting depth | ≤ 16 | `E_SCHEMA` (non-fatal, outside the stream receiver) |
| L-07 | string length | ≤ 65,536 chars (request args); ≤ 4,096 in results | `E_SCHEMA` / truncated flag |
| L-08 | array length | ≤ 10,000 | `E_SCHEMA` / truncated |
| L-09 | object keys | ASCII `[a-z0-9_]{1,32}`, unique | `E_BAD_JSON` |
| L-10 | numbers | **integers only: no floats at all, no `NaN`/`±Infinity`** (a token such as `1.5`, `1e3`, `3.0`, `-0.0` is refused); geometry travels as fixed-point strings (§5) | `E_BAD_JSON` |
| L-11 | UTF-8 | strict, no BOM, no overlong forms, no lone surrogates; a top level that is not an object | `E_BAD_JSON` |
| L-12 | max unanswered ping | 3 (15 s) | close |

A reader MUST read exactly `length` bytes (plus the 32-byte tag after the latch), authenticate **before** it parses, parse once, and MUST NOT scan for delimiters. After any framing or authentication error the connection is ended with **nothing sent** (no error frame, no `shutdown`, no resynchronisation attempt). Partial reads are looped; the length is a `u32` read as unsigned (a header of `FF FF FF FF` is 4 GiB and is refused by L-02, see PT-03). `N = 0` is `E_BAD_JSON`, decided from the header.

## 3. Session establishment

### 3.1 Messages (all closed schemas — unknown or missing fields ⇒ `E_SCHEMA`)

```
C→S  hello      {"client":{"name":"claude-cad-bridge-server","pid":<int>,"version":"<semver>"},
                 "id":"<uuid>","nonce_c":"<b64u 32 B>","type":"hello","v":[3],"want_class":"READ"}
S→C  hello_ack  {"build":"<connector build>","caps":["cursor","cancel"],"id":"<echo>",
                 "limits":{"max_frame":1048576,"max_inflight":1,"ping_ms":5000,"read_scanned":50000,"read_returned":5000},
                 "max_class":"READ","nonce_s":"<b64u 32 B>","pid":<int>,"proof_s":"<b64u 32 B>",
                 "session_id":"<b64u 16 B>","type":"hello_ack","v":3}
C→S  auth       {"id":"<uuid>","proof_c":"<b64u 32 B>","session_id":"<echo>","type":"auth"}
S→C  auth_ok    {"audit_head":"<64 hex>","id":"<echo>","ok_proof":"<b64u 32 B>","type":"auth_ok"}
```
The four handshake messages are **untagged** frames and `auth_ok` is the last untagged frame. `b64u` = base64url without padding. `want_class` is advisory; the connector grants `min(want_class, max_class)` and `max_class` is **fixed to `READ` in the READ-only phase** (set by the human at enable time; the client cannot raise it).

### 3.2 Transcript-bound proofs (amendment KG-1) and the session keys (G1A.2)

`K` = the 32-byte per-run key from `connection.json`. `canon` is the canonical encoding of §5.

* `H` = `canon(hello)` — the **validated** `hello` object exactly as the client sent it; **no member is excluded**.
* `A` = `canon(hello_ack` **minus** `proof_s)` — the **validated** `hello_ack` with exactly one member removed. `proof_s` is excluded because it is computed from `A`; `proof_c`, `auth` and `auth_ok` follow the transcript and are not part of it.

```
T        = SHA-256( "CCB3-TRANSCRIPT" ‖ 0x00 ‖ u32be(len(H)) ‖ H ‖ u32be(len(A)) ‖ A )
proof_s  = HMAC-SHA-256(K, "CCB3-S"  ‖ 0x00 ‖ T ‖ be32(pid_connector) ‖ be32(pid_client))
proof_c  = HMAC-SHA-256(K, "CCB3-C"  ‖ 0x00 ‖ T ‖ proof_s ‖ be32(pid_client) ‖ be32(pid_connector))
ok_proof = HMAC-SHA-256(K, "CCB3-OK" ‖ 0x00 ‖ T ‖ proof_s ‖ proof_c)            (carried in auth_ok)
session_secret = HMAC-SHA-256(K, "CCB3-SESSION" ‖ 0x00 ‖ T ‖ proof_s ‖ proof_c)
K_c2s = HMAC-SHA-256(session_secret, "CCB3-KEY-C2S" ‖ 0x00 ‖ 0x01)      K_s2c = HMAC-SHA-256(session_secret, "CCB3-KEY-S2C" ‖ 0x00 ‖ 0x01)
```
* **Binding.** Every member of `hello` and `hello_ack` — `v`, `want_class`, `max_class`, `caps`, `limits.*`, `build`, `client.*`, `pid`, `nonce_c`, `nonce_s`, `session_id`, `id`, and any member added by a future version — is inside `T`; changing any of them invalidates both proofs (55 of 55 mutations in the evidence experiment; the withdrawn version-1 proofs detected 11).
* **Domain and role separation.** Eight distinct labels (`T`, the three proofs, `session_secret`, the two direction keys and the frame tag) carrying the protocol version and a NUL terminator, none a prefix of another; the pid order is swapped between the two roles; `proof_c` contains `proof_s`; `ok_proof` has its own label. A reflected `proof_s` can never verify as `proof_c`.
* **Unambiguous concatenation.** `H` and `A` are length-prefixed with a fixed-width `u32` (frames are ≤ 4 MiB). Different `(hello, hello_ack)` pairs give the same `T` only through a SHA-256 collision (the closed schemas make the canonical encoding injective).
* **pids.** Each side uses the pids **observed from the operating system**; the claimed pids are also inside `H`/`A`, and the connector still refuses a `hello` whose claimed pid differs from the observed one.
* **Encoding constraints (normative).** (i) The endpoint canonicalises the **validated object**, not the wire bytes (so a benign re-encoding does not change `T`). (ii) Every string in `H`/`A` is restricted by the closed schemas to ASCII alphabets that need no JSON escaping; integers are in `[0, 2^31-1]`; no floats, booleans or nulls occur. (iii) A conformant writer MUST emit those characters literally — in particular `+` — and MUST NOT HTML-escape or `\u`-escape printable ASCII (the default .NET `System.Text.Json` encoder does and is **not** conformant; TV-03 contains a `+` for that reason). (iv) A mismatch between two implementations fails **closed** (`E_AUTH`).
* **Verification.** The client computes `T` from *its own sent hello* and the received `hello_ack` minus `proof_s`, verifies `proof_s` in constant time **before** sending `auth`, and verifies `ok_proof` in `auth_ok` before it considers the session authenticated. The connector verifies `proof_c` in constant time before accepting any `request`. Nonces are 32 fresh CSPRNG bytes per connection and are never reused.
* **Session keys.** `K` is used for exactly four computations (`proof_s`, `proof_c`, `ok_proof`, `session_secret`) and never MACs a frame; every frame after the latch is tagged under `K_c2s` (client → connector) or `K_s2c` (connector → client), which are fresh for every session (§14 N-5, K-9, K-10). The latch is **local and one-way** (T-1…T-9).
* The client's own bounds on `hello_ack` (class ceiling `READ`, a version it offered, known capabilities, limits within the specified ceilings) remain as **defence in depth** against a connector that holds the key; they are no longer load-bearing.

Peer checks (**heuristic — not a security boundary against the same user, see N-5/TH-05**): connector: client PID (from the pipe) → `OpenProcess` → image path equals the configured `…\.venv\Scripts\python.exe` and the command line contains `-m claude_cad_bridge.server`; client: server PID (from the pipe) equals `pid` in `connection.json` and the image is `acad.exe` under `%ProgramFiles%\Autodesk\AutoCAD 2026\` with a valid Autodesk publisher signature. A mismatch ⇒ `E_CLIENT_REJECTED` (connector, audited) or the client aborts with `E_CONNECTOR_UNAVAILABLE`.

### 3.3 Failure handling
Wrong/absent/late proof (a transcript mismatch is indistinguishable from a wrong key) ⇒ close **without a response body** (no oracle), audit `E_AUTH`; ≥ 3 failures in 60 s ⇒ the connector stops accepting for 60 s (`E_AUTH_THROTTLED` to the 4th attempt) and shows a message in AutoCAD. A `request` before `auth_ok` ⇒ close. After the latch a fatal error sends **nothing** either (§14 N-10.2 T-9, N-10.5).

## 4. Version negotiation (CCB-IPC/3)

This document specifies **protocol version 3**. **Version 1 (unbound proofs, magic `CCB1`) and version 2 (untagged frames, magic `CCB2`) are withdrawn before any deployment: implementations MUST NOT offer, accept or fall back to them.** `hello.v` is a non-empty list of integers the client supports (today exactly `[3]`); the connector selects the **highest value it also supports** and echoes it as `hello_ack.v`; none in common ⇒ `E_VERSION_UNSUPPORTED` (connection closed, nothing sent, audited). `[2]`, `[1,2]`, `[1]`, `[0]`, `[]` cannot select anything; `[2,3]` selects 3. Because `hello` is part of the transcript `T`, tampering with the list is detected even if a later version is negotiated; a version-1 or version-2 peer and a version-3 peer fail at the first four bytes (`E_BAD_FRAME`) — there is no negotiation between them and **no mode in which tags are optional** (T-3, T-4). `caps` lists optional features (`cursor`, `cancel`), and the client MUST NOT use a feature that is absent. The **READ-only phase** is a property of the connector's ceiling, not of the protocol version; the reserved message types `propose`, `challenge`, `commit`, `decision` (§10) are rejected with `E_CLASS_FORBIDDEN` until a future version defines and gates them. The connector also announces its build target; a mismatch with the running AutoCAD/.NET major (e.g. a .NET 8 build on a .NET 10 AutoCAD 2026 Update 1.2) is refused at `CCB_ENABLE` with `E_TARGET_MISMATCH` (CTL-13).

## 5. Message envelope and canonicalisation

Every post-handshake message: `{"id":…,"seq":…,"type":…,"v":3,…}` (`v` is the integer token `3`; `3.0` is a float and is refused).

```
request   {"args":{…},"class":"READ","deadline_ms":10000,"doc":"<doc_session_id|omit>","id":"<uuid>","seq":<int>,"tool":"<name>","type":"request","v":3}
response  {"audit_head":"<64 hex>","id":"<echo>","ok":true,"result":{…},"seq":<echo>,"truncated":false,"type":"response","v":3}
error     {"audit_head":"<64 hex>","error":{"code":"E_…","message":"<fixed text>","retry_after_ms":<int|omit>},"id":"<echo|null>","ok":false,"seq":<echo|null>,"type":"response","v":3}
cancel    {"id":"<new uuid>","seq":<int>,"target":"<request id>","type":"cancel","v":3}
ping/pong {"id":"<uuid>","seq":<int>,"type":"ping|pong","v":3}
shutdown  {"id":"<uuid>","reason":"<enum>","seq":<int>,"type":"shutdown","v":3}      (BOTH directions: the FIN of the sender's direction, §14 N-10.4; reason ∈ {exit, fault, limit} from the client, ∈ {disabled, exit, fault, limit} from the connector)
```
Rules: `id` is a version-4 UUID chosen by the sender, spelled exactly `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}` (lower case, hyphenated; no braces, no `urn:uuid:`, no upper case); `seq` is an integer in [1, 2³¹ − 1], starts at 1 in each direction and increases by exactly 1 (it is unrelated to the transport counter); `class` is **redundant** with the connector's compile-time table and exists only to catch client bugs (`E_CLASS_MISMATCH`); `deadline_ms` ∈ [100, 60000] (default 10000); errors before an `id` can be parsed use `"id":null`. Error `message` strings are **fixed** (never echo input, paths or content).

**Canonical JSON** (used for hashing, vectors and the audit chain): UTF-8; object keys sorted by Unicode code point (keys are restricted to ASCII `[a-z0-9_]`, so UTF-16/UTF-32 order cannot diverge); no insignificant whitespace; strings as `json.dumps(…, ensure_ascii=False)` with the minimal JSON escapes; integers in base-10 without leading zeros or `+`; **no floats anywhere** (a receiver does not require canonical encoding — the tag already authenticates the exact bytes — but it refuses every non-integer number token); **numbers that represent geometry or parameters in a hashed payload MUST be JSON *strings* in fixed-point decimal with exactly 9 fractional digits (round-half-even), never JSON numbers** (no float-format ambiguity); booleans/null lower-case. Reference: Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.

## 6. Concurrency, ordering, cancellation, timeouts

* **One in-flight request** per connection (L: `max_inflight=1`, pipelining disabled): a `request` while another is pending/executing ⇒ `E_BUSY` (`retry_after_ms`). Control messages (`ping`, `cancel`) are always accepted.
* **One connection** at a time: with `nMaxInstances=1` and the instance occupied, the operating system itself refuses a second connect (`ERROR_PIPE_BUSY`); the client maps that to `E_BUSY_CLIENT`. The connector sends nothing and the first connection is unaffected (a free instance is re-created only after the first connection ends).
* **Deadline:** the connector aborts work at the first slice boundary (≤ 200 ms) after the deadline ⇒ `E_TIMEOUT`; the transaction is aborted and the lock disposed. The client SHOULD set a socket-level wait of `deadline + 2 s`.
* **Cancel:** `cancel{target}` ⇒ if executing, abort at the next slice ⇒ the request completes with `E_CANCELLED`; unknown/finished target ⇒ ignored but audited. Cancel never touches another request.
* **Heartbeat:** the client sends `ping` every 5 s when idle; the connector answers `pong`; 3 missed (15 s) ⇒ the connector closes and aborts any work; the same applies in the other direction.
* **Ordering:** responses are delivered in request order (trivial with one in-flight).
* **Idle:** no valid `request` for 60 min (default) ⇒ the connector disables itself (CTL-07): it sends `shutdown(disabled)` and the session ends when the client's own `shutdown` is in (or after the 5 s grace, as an audited abrupt end).
* **End of a session:** `shutdown` is the last frame of the direction that sends it; the session ends gracefully only when **both** directions ended this way, in either order or simultaneously; anything else (EOF, a timer, a write failure) is an **audited abrupt end** (§14 N-10.4, S-1…S-15). A request that reaches the connector after the connector's own `shutdown` is never executed.

## 7. Result size, paging

Results are bounded by L-02 and by tool limits (`read_scanned` 50,000 objects, `read_returned` 5,000, page 200). When a result is cut, `truncated:true` and (if `cursor` ∈ `caps`) `"next":"<opaque cursor>"` are returned; a cursor is bound to `(session_id, doc_session_id, tool, args_hash, version)` and is invalid if any of those changed (`E_DOC_CHANGED`). Text fields are stripped of control, bidi-override and zero-width characters, truncated at 4,096 chars, and every result object carries `"untrusted_content":true` where free text from the drawing appears. Non-finite or out-of-range numbers (|x| > 1e12) are emitted as `null` with `"non_finite":true`.

## 8. Replay protection, restart and stale connections

1. **Within a session:** `id` values are kept in a set for the life of the session (bounded by session length; the set is dropped with the session); a repeated `id` ⇒ `E_REPLAY` (**not executed**, audited). `seq` must be exactly `last+1` ⇒ else `E_SEQ`.
2. **Across sessions:** frames recorded from an old connection are useless — every session starts with `hello`/`auth` using fresh nonces under a fresh `session_id`, which gives fresh direction keys, so a recorded tagged frame fails its tag in any other session (CT-08); the first message of a connection that is not `hello` closes it.
3. **Server (client) restart:** the connector detects EOF/broken pipe, aborts any in-flight work (audit `aborted`), drops the session (**no resumption, ids are never re-used**) and returns to *listening*. The restarted client re-reads `connection.json`, performs a new handshake and calls `cad_list_documents` again.
4. **Connector restart / AutoCAD crash:** the pipe vanishes; the client treats connect failure or a stale `connection.json` as `E_CONNECTOR_UNAVAILABLE` and backs off (1 s, 2 s, 4 s … ≤ 60 s, ±20 % jitter); it never starts AutoCAD.
5. **Stale connection:** heartbeat (§6) bounds how long a dead peer is believed.
6. **Idempotency:** READ requests are idempotent; a client that lost a response MAY re-issue the call with a **new** `id` (never re-send the old frame).

## 9. Error codes (stable; `message` text is fixed per code)

A connection-fatal error (**closed**) never produces a frame: the session simply ends and the audit records the code. Errors marked *kept* are ordinary tagged responses.

| Code | When | Connection | Retry | Audited |
|------|------|-----------|-------|---------|
| `E_BAD_FRAME` | magic/timeout violation | closed, **nothing sent** | no | yes |
| `E_FRAME_TOO_LARGE` | length > cap (checked from the header, before any body byte is stored) | closed, nothing sent | no | yes |
| `E_BAD_JSON` | invalid UTF-8, duplicate key, NaN/Inf, **a float**, invalid syntax, illegal key, a top level that is not an object, **`N = 0`** | closed, nothing sent | no | yes |
| `E_SCHEMA` | unknown/missing field, wrong type, depth/length limits | kept (post-auth) / closed (pre-auth) | no | yes |
| `E_VERSION_UNSUPPORTED` | no common version | closed | no | yes |
| `E_AUTH` | bad proof, message before auth, unknown session, a handshake message after the latch | closed, nothing sent | no | yes |
| `E_AUTH_THROTTLED` | lock-out after repeated failures | closed | after 60 s | yes |
| `E_CLIENT_REJECTED` | peer image/publisher/command-line check failed | closed | no | yes |
| `E_BUSY` | request while one is in flight / slot occupied / lock unavailable | kept | yes (`retry_after_ms`) | yes |
| `E_BUSY_CLIENT` | **client-side code** for the OS refusal (`ERROR_PIPE_BUSY`) of a second connection; the connector sends nothing | first connection unaffected | later | the connector audits a "connection attempt refused" count only if the OS reports it |
| `E_TIMEOUT` | deadline exceeded | kept | yes (new id) | yes |
| `E_CANCELLED` | cancelled by client | kept | yes | yes |
| `E_REPLAY` | repeated request `id` | kept | no | yes |
| `E_SEQ` | `seq` not `last+1`; **any byte after a received `shutdown`** | closed, nothing sent | no | yes |
| `E_CLASS_FORBIDDEN` | tool/message class above `max_class` (PROPOSE/COMMIT, approval messages) | kept | no | yes |
| `E_CLASS_MISMATCH` | request `class` ≠ connector table | kept | no | yes |
| `E_UNKNOWN_TOOL` | tool not in the connector table | kept | no | yes |
| `E_DOC_NOT_FOUND` / `E_DOC_CLOSED` | unknown / closed `doc_session_id` | kept | after re-listing | yes |
| `E_DOC_CHANGED` | `version` changed during read or cursor invalid | kept | yes | yes |
| `E_LIMIT` | scan/return/depth/allocation budget hit (kept); **replay-set cap, or a frame other than a valid `shutdown` at the reserved counter** (closed, nothing sent) | kept / closed | with narrower args | yes |
| `E_UNEXPECTED_MODIFICATION` | read-only-violation latch tripped | the request is answered with this code, then the connector sends `shutdown(fault)` and is disabled | no (human re-enable) | yes |
| `E_AUDIT_UNAVAILABLE` | audit append failed ⇒ operation refused | kept | later | (best effort) |
| `E_TARGET_MISMATCH` | build target ≠ running AutoCAD/.NET | enable refused | no | yes |
| `E_PIPE_SQUATTED` | first-instance creation failed | enable refused | no | yes |
| `E_CONNECTOR_DISABLED` | enable switch off | n/a | after human enable | yes |
| `E_SHUTDOWN` | connector closing: the answer to a request that was in flight when the connector sent its `shutdown` (O-1) | the session ends when both `shutdown`s are exchanged | later | yes |
| `E_FRAME_AUTH` | **audit only, never sent**: a tagged frame whose tag does not verify (forged, altered, reordered, replayed, dropped, duplicated, injected or from another session) | closed, nothing sent | no | yes (counter value only) |
| `E_INTERNAL` | caught exception (no details returned) | kept | maybe | yes |
| `E_CONNECTOR_UNAVAILABLE` | **server-side only**: no pipe, stale file, broken pipe, failed peer check | — | back-off | server audit |
| *(reserved, G3)* `E_STALE_PROPOSAL`, `E_CHALLENGE_EXPIRED`, `E_APPROVAL_REQUIRED`, `E_APPROVAL_REJECTED` | approval protocol | — | — | — |

## 10. Reserved: approval protocol messages (NOT in the READ-only phase; defined so that they can be rejected unambiguously)

States: `PROPOSED → CHALLENGED → {APPROVED | REJECTED | EXPIRED | CANCELLED | INVALIDATED} → COMMITTING → {COMMITTED | FAILED}`.

* `propose` (class PROPOSE) → response `{"challenge_id":"<128-bit b64u>","expires_at":"<UTC>","payload_hash":"<64 hex>","proposal_id":"…","summary":"<connector-generated text>"}`. The summary and the on-screen `XXXX-XXXX` code come **from the connector's canonical binding**, never from client text.
* Binding: `payload_hash = SHA-256("CCB-PAYLOAD-V1\n" ‖ canonical_json(binding))`; `binding` = `{connector_build, doc{fingerprint, session_id, version}, expires_at, operation{name, version}, params{fixed-point strings}, protocol, targets[{handle, state_hash}]}` (vector TV-02).
* `commit` (class COMMIT) arguments: **only** `{"challenge_id":…,"proposal_id":…}`. The connector accepts it only if its own record says `APPROVED` ∧ unexpired ∧ unused ∧ the binding recomputed **inside the lock/transaction of the write** equals `payload_hash`. The nonce is consumed whatever happens.
* Human decision: made **only** in an AutoCAD dialog (default = Reject, Esc = Reject, no remember), optionally behind Windows Hello. There is **no** protocol message that carries an approval; therefore nothing to forge or replay. `decision_source` ∈ {`human_ui_dialog`, `human_os_consent`, `timeout`, `agent_cancel`, `system_invalidated`}; `policy_auto` is forbidden; **no value corresponds to an LLM statement**.
* Invalidation triggers: TTL (120 s default, 300 s max), document edited (`version` ≠), closed, saved-as/renamed, connector or session restart, superseding proposal for the same targets, any `cancel`, `E_UNEXPECTED_MODIFICATION`.
* READ-only-phase behaviour: any of `propose|challenge|commit|decision` ⇒ `E_CLASS_FORBIDDEN` (PT-34).

## 11. Connector audit record (metadata only) and chain

Fields: see Architecture AD-12. Chain: `hash_n = SHA-256(hash_{n-1} ‖ canonical(record_n))` with `hash_0 = 64 × "0"`, where `hash_{n-1}` is the 64-char lower-case hex string and `record_n` excludes `prev_hash`/`hash`. Each response includes the current head (`audit_head`); the server stores it in its own audit and the connector stores the server-reported head from the next request, so truncation of either log is detectable (AC-42). Segments end with a `{"type":"seal","count":n,"last_hash":…}` record.

**The `audit_head` of `auth_ok` is not an anchor.** `auth_ok` is an untagged frame and `ok_proof` covers neither its `audit_head` nor its `id` (nor is `auth.id` covered by `proof_c`), so a party in the path can replace them without holding `K`. A client MUST NOT record, store or compare the head received in `auth_ok`; it takes anchors only from tagged frames. No computed value of §14 depends on this rule. (Finding R-01 of [PF-06 review 001](audit/pma_r2_evidence/pf06_review_001/REVIEW_RESULT.md).)

## 12. Test vectors (reference values computed with Python 3.13 stdlib by `vectors.py`; re-computed by `tests/test_docs_consistency.py`)

**TV-01 — tagged frame of a `ping`** (client → connector, counter 0, key `K_c2s` of TV-03). Canonical payload (73 bytes):
`{"id":"00000000-0000-4000-8000-000000000001","seq":1,"type":"ping","v":3}`
Frame (hex, 40 + 73 = 113 bytes): `43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a337d70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182` (the last 32 bytes are the tag).

**TV-02 — approval payload hash** (illustrative operation `illustrative_move`, **not a tool**). Canonical binding (542 bytes):
`{"connector_build":"0.0.0-spec","doc":{"fingerprint":"6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f","session_id":"d-0001","version":"a1b2c3d4-0000-4000-8000-00000000abcd"},"expires_at":"2026-12-01T09:02:00Z","operation":{"name":"illustrative_move","version":1},"params":{"dx":"1.500000000","dy":"0.000000000","dz":"0.000000000"},"protocol":1,"targets":[{"handle":"2A3F","state_hash":"867d25357ec3f5c57cac2e242a889eab8998b1310c3ca27cd6ec88c1b8442197"},{"handle":"2A40","state_hash":"aa571829051bacd653f33c2d513e92120c0b8271fd6b5ea344f3da79cb5ebf14"}]}`
`payload_hash = 3ccdcec2337054efd08229d0ddf3b6569047de4281287b826f9c4e5b6531f770` · display code `3CCD-CEC2`. Changing any one byte of the binding (e.g. `dx` `1.500000000`→`1.500000001`) MUST change the hash (negative control in the test).

**TV-03 — transcript-bound handshake and session keys (CCB-IPC/3).** `K` = bytes `0x00..0x1f`; `nonce_c` = bytes `0x40..0x5f` = `QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8`; `nonce_s` = bytes `0x60..0x7f` = `YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8`; `session_id` = bytes `0x10..0x1f` = `EBESExQVFhcYGRobHB0eHw`; `pid_client` = 4242, `pid_connector` = 1717; message id `00000000-0000-4000-8000-000000000001`; `build` = `0.0.0-g1a+fake`.
`H` (218 bytes) = `{"client":{"name":"claude-cad-bridge-server","pid":4242,"version":"0.1.0"},"id":"00000000-0000-4000-8000-000000000001","nonce_c":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","type":"hello","v":[3],"want_class":"READ"}`
`A` (351 bytes) = `{"build":"0.0.0-g1a+fake","caps":["cancel","cursor"],"id":"00000000-0000-4000-8000-000000000001","limits":{"max_frame":1048576,"max_inflight":1,"ping_ms":5000,"read_returned":5000,"read_scanned":50000},"max_class":"READ","nonce_s":"YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8","pid":1717,"session_id":"EBESExQVFhcYGRobHB0eHw","type":"hello_ack","v":3}`
`T = 897f3d15113d202e022997eb2355f844c1b3f76a18e33ec10c250eb8691530db`
`proof_s = LzGt7mcOFdiOxGBbXSHvUgfFp6tM0DgMvyBFnJCY1kk` (hex `2f31adee670e15d88ec4605b5d21ef5207c5a7ab4cd0380cbf20459c9098d649`) · `proof_c = zTDnX-JzS_0yLh1f30hblspe-TjQOaFor2oSbh36kGM` (hex `cd30e75fe2734bfd322e1d5fdf485b96ca5ef938d039a168af6a126e1dfa9063`) · `proof_c ≠ proof_s` (reflection check).
**TV-03c — key confirmation:** `ok_proof = IPamrEDGhnjFl9wFEyVZ0V-1GmDalWmFb4IY9xB_ZO4` (hex `20f6a6ac40c68678c597dc05132559d15fb51a60da9569856f8218f7107f64ee`).
**TV-03k — session keys:** `session_secret = 821a9fff4c9e11667cd76f72f139182ded129129a0ea6439ab9bcfd6f5c1fc56` · `K_c2s = 2d52cedd14a9d9230e7ba0811b25690bb0df186b5c9493e2909d5d3da14524ba` · `K_s2c = b4f2f480f3eb1124bd4bc0d673be0572113887be24a639cf137b740cba6a1fa4`.
**TV-03m — mutation table:** the 55 single-parameter mutations of `H` and `A` (every leaf changed, every member removed, an unknown member added, array elements added/removed/reordered) each yield a different `T`, `proof_s`, `proof_c` and `ok_proof`; table digest (SHA-256 of the 55 lines `index|mutation|proof_s'|v2:detected|v1:detected/UNDETECTED`; the column labels keep their G1A.1 spelling) = `75950ca3a3d2e1f3988a31b2f2ee54e49ac3c458262796e65d5c0341e7aff9b9`, reproduced by the production code (`tests/test_protocol_amendment.py`) and by the independent R2 scratch model (`docs/audit/pma_r2_evidence/pma2_model.py`); the withdrawn version-1 proofs detect 11 of the 55.
*Withdrawn values for the same inputs, which MUST NOT verify:* version 1 `proof_s` `O3ZSwOQ2JXESBGdUHfS7auPLFW4HjeVAwRkTGVX1fbY`, `proof_c` `RAPPLp6jT_F0n9w4-6GWOaxCoXqB13IKTyNKQEtRQJA`; version 2 `T` `ed78a2ead0d7d28cf62e021895c691645b134af1c429497202645e6a1282db3c`, `proof_s` `BJJkynDpUyLRtGWCCT3cbSnTMHFiJnN5tShW5cPVm7Q`, `proof_c` `TUPchqWEbQ83fazWhZ5V4kI39XgH3Kmj2BCpd9HEjAM`, `ok_proof` `IUxdY5KtLcPOGF7cnOLH7PXSUCJfVXOseI0XHeCAeiQ`.

**TV-04 — audit hash chain.** Record 1 `{"class":"READ","decision":"none","request_id":"00000000-0000-4000-8000-000000000001","result":"ok","seq":1,"tool":"cad_list_documents","ts_utc":"2026-12-01T09:00:00Z"}`, record 2 `{"class":"READ","decision":"none","request_id":"00000000-0000-4000-8000-000000000002","result":"E_DOC_NOT_FOUND","seq":2,"tool":"cad_get_document_summary","ts_utc":"2026-12-01T09:00:05Z"}`.
`hash_1 = 8b3220ad029a2aebdc6febb790330d693bdf51e9d2887d03b1ed8b7834ccbbcd` · `hash_2 = 8e67f3e97212e664134c90b61cad9c7ec7ebb1cd662efbd13ea40baebe7b6d9f` · if record 2's `result` is edited to `ok`: `hash_2' = b878fa9e0e32681dcc84cac213219a6ff0873b880dc4e6f228a0827ed667c8e1` ≠ `hash_2` (tamper detected).

**TV-05 — must-reject inputs** (no hash; expected outcome in the PT table): header `FF FF FF FF` · magic `CCB1` / `CCB2` (withdrawn versions) · `N = 0` · payload with duplicate key `{"a":1,"a":2}` · payload `{"v":NaN}` · payload `{"v":1.5}` / `{"v":3.0}` (floats) · invalid UTF-8 byte `C3 28` · nesting depth 17 · request containing field `"approved":true`.


**TV-06 to TV-09 (CCB-IPC/3 frame vectors).** Inputs as TV-03. The frame streams of TV-06 were produced by two executable endpoints in the design phase; in the production model the client frames are emitted by the production client, and the connector frames are built from the table and accepted by it (`tests/test_protocol_v3.py::test_tv06_…`); TV-07 and TV-08 pin the counter and length encodings; TV-09 is the receiver verdict set.

**TV-06 — a complete graceful conversation, both directions**

| Dir · counter | Payload (canonical) | N | Tag |
|---------------|---------------------|---|-----|
| c2s · 0 | `{"id":"…0001","seq":1,"type":"ping","v":3}` | 73 | `70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182` |
| c2s · 1 | request `cad_list_documents`, `deadline_ms` 10000, id `…0002`, seq 2 | 149 | `9d08ba6412d980aee8d506f27d39c5bb6a16b83fecbfb59b0d8dd84295508799` |
| c2s · 2 | ping id `…0003` seq 3 | 73 | `2c3751bb057f97575d9a1d0d6546d0ca11e1272cfe8bfc13a7fb9ec78604c294` |
| c2s · 3 | request `cad_query_entities`, args `{"limit":200,"types":["LINE","CIRCLE"]}`, `doc` `d-0001`, id `…0004`, seq 4, deadline 5000 | 200 | `0f7a8ec4b0a8064cfa5f99443839a9dcf73c6cb7be11ba5541a2f44648890467` |
| c2s · 4 | cancel id `…0005` seq 5 target `…0004` | 123 | `4526935556f96a305386db2359442301811ac51eefba590b0a6e79fb08d7a0ed` |
| c2s · 5 | ping id `…0006` seq 6 | 73 | `bb81dec91d97eed2c515e9b1c9becdcb8eb52efc9229b55532d95ef2b23e335a` |
| c2s · 6 | request `cad_get_document_summary`, args `{"count":3}`, id `…0007` seq 7 | 164 | `1d3580c62f4a17af2b3a6b209cd0cc83cfa30256fce111bf8d3e8261b5d91e4b` |
| c2s · 7 | **shutdown** reason `exit`, id `…0008`, seq 8 | 93 | `ee695c5e4684503b7147fded488eb8aea532eeffa07c3d5a3304b04c22787820` |
| s2c · 0 | pong id `…0001` seq 1 | 73 | `2d287b27e290a459516275b47da09c386ae614d2727438325f99a714f98ba86e` |
| s2c · 1 | response ok, `audit_head` 64×`0`, result `{"documents":[{"doc":"d-0001","saved":true}]}`, id `…0002` seq 2 | 240 | `696980d4d54a1ad7c4e2f776d39b3c618857e90e75a93f30ab568e65d0f8f360` |
| s2c · 2 | pong id `…0003` seq 3 | 73 | `c064d57a2aaf01a51b93c57bbabc3931a734b4881193ee051a2ff8b968665916` |
| s2c · 3 | response error `E_CANCELLED` ("Request cancelled."), `audit_head` 64×`1`, id `…0004` seq 4 | 230 | `4470435aa511894fac7086fea058c771808052762ec28222949fa87f4811d53e` |
| s2c · 4 | pong id `…0006` seq 6 | 73 | `0a396c786fd284a70b28df81d62fc5482485055f1c79e3fbc75f8e8b5dc3193f` |
| s2c · 5 | response error `E_CANCELLED` (**the client's shutdown cancelled the in-flight request, O-2**), `audit_head` 64×`2`, id `…0007` seq 7 | 230 | `2948c3a2d21c522fcd9577847bf35c65c4e7e0829d0d9a8de92972f9eae88b06` |
| s2c · 6 | **shutdown** reason `exit`, id `…0009`, **seq 1**, at counter 6 | 93 | `477d54fa1bb4ed2410c20f63c166e2aa787180a0a449a7c04e32e639dd15297d` |

* c2s stream SHA-256 (8 frames, 1,268 bytes) `3be2c71898698887321d6c5b33e8d429fbbabb8f3fc9e133444f0aea8a8ae57e` — **identical to R1** · s2c stream SHA-256 (7 frames, 1,292 bytes) `7ab29423709434748c35663a8c8185eb6067f81582014d806c7991f01471eb5b` (new).
* First frame, full wire bytes (c2s · 0): `43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a337d70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182`
* Last frame, full wire bytes (s2c · 6, the connector's `shutdown`): `434342330000005d7b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303039222c22726561736f6e223a2265786974222c22736571223a312c2274797065223a2273687574646f776e222c2276223a337d477d54fa1bb4ed2410c20f63c166e2aa787180a0a449a7c04e32e639dd15297d`

**TV-07 — counter-encoding boundary (same payload: the 73-byte ping, key `K_c2s`)**

| counter | `u64` bytes | tag |
|---------|-------------|-----|
| 0 | `0000000000000000` | `70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182` |
| 1 | `0000000000000001` | `95f08770456b2918ecfaa68c3b5cd20b6ef2c43310c40e7fa8413d7fee4f989e` |
| 255 | `00000000000000ff` | `cbd494db47e83bb55afd9859e56b8b5e446d3dcbfc01cfcfb1466a84f1a7cf52` |
| 256 | `0000000000000100` | `a5f4a69e3dfba8393c5c0c83384d683fca2887fea22ee40f6dac0f66fc139621` |
| 65535 | `000000000000ffff` | `c7c5594b59db56c67082756e7ae20f9575a802ca7633cf7873d27f7c601702b4` |
| 65536 | `0000000000010000` | `2b3d8e27a8bb4847b7306e71bd57d7b3a28b436af4f39093a953d6c180228bc4` |
| 2³² − 2 | `00000000fffffffe` | `2c8de695426e72018210bc97512af6129a5ae64a71b5e8302a6811b7c21b8337` |
| 2³² − 1 | `00000000ffffffff` | `c1bf2d42743f9d45c054204cf929579e8c4d3d43f959648d5963ef005ab860b5` |

A tag for counter 2³² does not exist (the function refuses it) [V].

**TV-08 — length-encoding boundary (counter 0, key `K_c2s`; payload `{}` for N = 2, otherwise `{"p":"` + `a`×(N−8) + `"}`)**

| N | header | tag | frame SHA-256 |
|---|--------|-----|---------------|
| 2 | `4343423300000002` | `6acc2cd296f572013b7dfafaf6f0216e5b43d05332b3a3bae9ef44604653a471` | `abfaeedb5c4821bafdbecbd2f28b2f949054d1535244ed42507e4e17cd0ca7ad` |
| 8 | `4343423300000008` | `a786d3d8f0523a1cf3eea00a5155887072fc112acabdc3555f276c8e664ca584` | `3682ff98e9fb6b3935953cb048dee9c025cdf1452920d1010f416eeefd367914` |
| 255 | `43434233000000ff` | `de88b92449bdc12f71a5c2730fc0221b2ec5fe853db20d3319f7623909cdde2e` | `78c1611cb7d3dc4d00eefbf08e97ff2ddf2d44fc48d95cdee810aff3d3ec6d29` |
| 256 | `4343423300000100` | `9e356bdec2b0d60463288c0f6bbe5110787fb8ea528d1b009830b128211f39c3` | `c65cf2fd9479cf72c9fb3eb1c19a85dceff7ccfd4c3c9d6064e49426b717a2eb` |
| 65535 | `434342330000ffff` | `99af7c18eaae466f00e904dd9193f44bd9aefc67ff41c97b1be4c61de7d6a385` | `93dcebffab74640f0c799df55a8fbf1f96f55acbc182c790b8d15ec20d58e447` |
| 65536 | `4343423300010000` | `ce126aca5464869902059c4bf2fe8f305a64df2efbd2a8928f84309236572e6f` | `6751e662f3549b7e8bf85b96397b5adabab8c3417f27defc591789bfdf5a56e9` |

**TV-09 — receiver verdict set and attack tables**

* **IP-01 receiver set (sealed package 001):** 272 cases (`ip01/ip01_inputs.json`, 291,318 stream bytes): the two valid conversations, 223 stream attacks, 18 framing/JSON/limit cases, 7 shutdown-schema cases, 3 after-FIN cases, 4 reserved-counter cases, the empty stream and 14 truncations (2 + 223 + 18 + 7 + 3 + 4 + 1 + 14 = 272). Verdict distribution of the reference: `GRACEFUL` 7 · `E_FRAME_AUTH` 184 · `ABRUPT` 43 · `E_SEQ` 25 · `E_BAD_JSON` 7 · `E_FRAME_TOO_LARGE` 3 · `E_BAD_FRAME` 2 · `E_LIMIT` 1. Reference results SHA-256 `8a4ee44a168bf487154e9c3ec8c444012606d5fed7b711be35e81544dd91f2c5` — **the Node.js output file has the same SHA-256 byte for byte.**
* **Attack table:** 223 mutations (119 on the c2s stream, 104 on the s2c stream) — table SHA-256 `80c8978506847ad3d2cb9d29d3acb68d7f7f62ccfdb8e908d533f02cde0831af`; verdicts `E_FRAME_AUTH` 183, `ABRUPT` 19, `E_SEQ` 21; **no stream ends `GRACEFUL`, nothing out of place is ever accepted**.


## 13. Protocol conformance tests (testable specification; run against a fake connector/peer at G1, against the real connector at G2)

| ID | Input / action | Expected | Maps to |
|----|----------------|----------|---------|
| PT-01 | TV-01 tagged frame after auth | `pong`, same `id` echoed, tagged under `K_s2c` | AC-25, AC-32 |
| PT-02 | magic `CCB1` / `CCB2` (the withdrawn versions) or any other wrong magic | `E_BAD_FRAME`, close, **nothing sent**, no allocation | AC-25 |
| PT-03 | length `FF FF FF FF`; length 4,194,305; length = cap + 1 | `E_FRAME_TOO_LARGE` **before** allocation (process allocation delta < 1 MiB); length = cap with valid JSON accepted | AC-25 |
| PT-04 | header then stall 6 s | `E_BAD_FRAME`, close; connector still accepts a new connection | AC-26 |
| PT-05 | 1 byte/s trickle of a header | closed at ≤ 5 s (slow-loris) | AC-26 |
| PT-06 | invalid UTF-8 / BOM / lone surrogate | `E_BAD_JSON` | AC-25 |
| PT-07 | duplicate key / key with uppercase or > 32 chars | `E_BAD_JSON` | AC-25 |
| PT-08 | `NaN`, `Infinity`, `-Infinity`, hex numbers, **floats (`1.5`, `3.0`, `1e3`)**, a top level that is not an object | `E_BAD_JSON` | AC-25 |
| PT-09 | depth 17; string 65,537; array 10,001 | `E_SCHEMA` | AC-25 |
| PT-10 | unknown field (e.g. `"approved":true`), missing required field, wrong type, non-UUID `id` | `E_SCHEMA`, **not executed** | AC-25, AC-11 |
| PT-11 | `hello.v=[1]`, `[2]`, `[1,2]`, `[4,5]`, `[0]`, `[]` ⇒ fail; `[2,3]`, `[1,2,3]`, `[3,4]` ⇒ selects 3 (1 and 2 can never be selected) | `E_VERSION_UNSUPPORTED` / `E_SCHEMA`; `v=3` | AC-27 |
| PT-12 | wrong `proof_c`; correct proof with a different `session_id`; 4 failures in 60 s | `E_AUTH` + close (no body); 4th ⇒ `E_AUTH_THROTTLED`, no accepts for 60 s | AC-23, AC-33 |
| PT-13 | send `proof_s` as `proof_c` (reflection); see also NT-13/14 | `E_AUTH` | AC-23 |
| PT-14 | `request` before `auth_ok` | close | AC-23 |
| PT-15 | TV-03 inputs (H, A, T, proof_s, proof_c) and TV-03c | all equal the vector values | AC-23 |
| PT-16 | repeat a `request` `id` | `E_REPLAY`, executes once | AC-28 |
| PT-17 | `seq` gap or regression | `E_SEQ`, close, nothing sent | AC-28 |
| PT-18 | replay all frames recorded from a previous session into a new connection | first frame not `hello` ⇒ close; with a fresh `hello` the old `auth` ⇒ `E_AUTH`; a recorded tagged frame in another established session ⇒ `E_FRAME_AUTH` | AC-28 |
| PT-19 | tool of class PROPOSE/COMMIT; message `propose`/`commit`/`challenge`/`decision` | `E_CLASS_FORBIDDEN`, audited, not executed | AC-11 |
| PT-20 | `class:"READ"` on a tool whose table class differs | `E_CLASS_MISMATCH` | AC-11 |
| PT-21 | unknown tool name; case/Unicode look-alike of a real name | `E_UNKNOWN_TOOL` | AC-11 |
| PT-22 | second connection while connected | OS refuses (`ERROR_PIPE_BUSY`) → client reports `E_BUSY_CLIENT`; first connection unaffected and still answers `ping` | AC-29 |
| PT-23 | second `request` while one runs | `E_BUSY`; first completes normally | AC-29 |
| PT-24 | query exceeding `deadline_ms` | `E_TIMEOUT` ≤ deadline + 200 ms + scheduling; transaction aborted; next request succeeds | AC-26, AC-15 |
| PT-25 | `cancel` of a running request | `E_CANCELLED`; transaction aborted | AC-31 |
| PT-26 | no `ping` for 15 s | connector closes, aborts work; new `hello` works | AC-30 |
| PT-27 | kill and restart the client | new `session_id`; old `session_id` rejected; no resumption | AC-30 |
| PT-28 | `connection.json` (`"v":3`, `ccb-v3-` endpoint) with dead PID, wrong `started_utc`, version 1 / 2 / `3.0`, a `ccb-v2-` endpoint or a constant key | client refuses (`E_CONNECTOR_UNAVAILABLE`), back-off timings 1/2/4 s ± 20 % | AC-30, AC-53 |
| PT-29 | pre-create the pipe name | connector refuses to listen (`E_PIPE_SQUATTED`), audited | AC-22 |
| PT-30 | result larger than the cap | `truncated:true` (+ `next`), frame ≤ cap | AC-51 |
| PT-31 | make audit append fail | `E_AUDIT_UNAVAILABLE`, operation **not** executed | AC-40 |
| PT-32 | peer is a different `python.exe`/command line | `E_CLIENT_REJECTED` (documented as heuristic) | AC-24 |
| PT-33 | recompute TV-02 and TV-04; flip one byte | hashes match / change | AC-05, AC-41 |
| PT-34 | any response/error | echoes request `id` and `seq`; pre-parse errors use `null` | AC-32 |
| PT-35 | build-target mismatch (fake host reports .NET 10 for a .NET 8 build) | `E_TARGET_MISMATCH`, no listener | AC-82 |

### 13.1 Handshake binding tests (amendment KG-1) — negative-test matrix NT-01 … NT-26

Every row passes only if no authenticated session results (client: `E_AUTH` or an earlier schema/version refusal and never `READY`; connector: silent close) and no handler starts.

| ID | Mutation or confusion | Expected |
|----|-----------------------|----------|
| NT-01 | `hello.v` list changed (element added/replaced) | `E_AUTH` (or refusal when 2 is absent) |
| NT-02 | `hello.want_class` changed | `E_AUTH` |
| NT-03 | `hello.client.name/version` changed (pid ⇒ `E_CLIENT_REJECTED`) | `E_AUTH` |
| NT-04 | `hello.id` / `hello_ack.id` changed | `E_AUTH` / `E_VERSION_UNSUPPORTED` (id echo check) |
| NT-05 | `nonce_c`, `nonce_s`, `session_id` replaced | `E_AUTH` |
| NT-06 | `hello_ack.max_class` raised | `E_AUTH` (the proof fails before any client bound) |
| NT-07 | each `limits.*` member changed or removed | `E_AUTH` / `E_SCHEMA` |
| NT-08 | `caps` reordered, shortened, emptied, extended | `E_AUTH` |
| NT-09 | `build`, `pid`, `v`, `type` changed | `E_AUTH` / `E_CONNECTOR_UNAVAILABLE` / `E_VERSION_UNSUPPORTED` / `E_SCHEMA` |
| NT-10 | any member removed | refusal (`E_SCHEMA`) |
| NT-11 | unknown member added | `E_SCHEMA` |
| NT-12 | all 55 generated mutations: transcript and all proofs differ; table digest equals TV-03m; every mutation refused end to end | all detected |
| NT-13 | label `S` used for `proof_c`; `proof_c` without `proof_s` inside; `proof_s` reflected; `ok` label | `E_AUTH` |
| NT-14 | pid order swapped | `E_AUTH` |
| NT-15 | withdrawn version-1 proofs presented | `E_AUTH` |
| NT-16 | `hello.v=[1]` / `[2]`; magic `CCB1` / `CCB2`; `hello_ack.v=1` / `2` | `E_VERSION_UNSUPPORTED` / `E_BAD_FRAME` |
| NT-17 | in-transit rewrite of `hello_ack` after the connector computed `T` | client `E_AUTH`, no `auth` sent |
| NT-18 | in-path rewrite of `hello` towards the connector, naive client | connector `E_AUTH` on `proof_c` |
| NT-19 | replay of a recorded complete handshake | `E_AUTH` |
| NT-20 | forged `auth_ok` (wrong / foreign / missing `ok_proof`, or no connector) | client never `READY` |
| NT-21 | benign re-encoding of `hello` (whitespace, key order) | **accepted**, same `T` |
| NT-22 | non-conformant canonical writer (escaped `+`) | `E_AUTH` (fail closed) |
| NT-23 | `auth.session_id` ≠ `hello_ack.session_id` | `E_AUTH` |
| NT-24 | proof of 31/33 bytes, wrong alphabet, non-canonical base64url, empty | `E_SCHEMA` (pre-auth close) |
| NT-25 | constant-time comparison used (static check); timing itself measured later (OE-2) | pass / recorded |
| NT-26 | mutation-sensitivity run: each defect (T omits a member, proof omits T or `proof_s`, labels equal, pid order equal, check removed) killed by a test; the whole eight-label register is distinct and prefix-free | all killed (evidence in the G1A.1 and G1A.2 reports) |

### 13.2 Per-message-authentication matrix (G1A.2) — FM, CT, ST, SD, IO, MT, KY, IP-P1

A row passes only if the receiver accepts **nothing** except the genuine frames in their genuine places, ends with the stated verdict, sends nothing after a fatal error, aborts in-flight work, audits without content, and never feeds unauthenticated bytes to the JSON parser. Every row has at least one permanent test in `tests/test_protocol_v3.py` or `tests/test_protocol_v3_streams.py` (the traceability test fails if a row has none); the scratch evidence of the design is `docs/audit/pma_r2_evidence/`.

**Frame format (FM)**

| ID | Mutation / input | Expected | Design scratch |
|----|------------------|----------|---------|
| FM-01 | magic `CCB2`/`CCB1` (withdrawn versions) | `E_BAD_FRAME` | ✓ |
| FM-02 | first byte wrong; `CC` then end of stream | `E_BAD_FRAME`; abrupt `eof_mid_frame` | ✓ |
| FM-04/05 | `N`=0 (header only; later bytes ignored); `N`=1 authenticated `{` | `E_BAD_JSON` | ✓ |
| FM-06/07/08 | `N` = cap valid; cap+1, `FFFFFFFF`, above hard ceiling with oversized configured cap | accepted; `E_FRAME_TOO_LARGE` from the header | ✓ |
| FM-09 | tag missing / short by 1 / one bit flipped | abrupt `eof_mid_frame` ×2; `E_FRAME_AUTH` | ✓ |
| FM-10 | authenticated payloads: duplicate key, NaN, BOM, invalid UTF-8, array | `E_BAD_JSON` | ✓ |
| FM-11 | untagged frame in tagged traffic, alone / followed by a genuine frame | abrupt; `E_FRAME_AUTH` | ✓ |
| FM-12/13 | handshake frame 4096 vs 4097 bytes; worst-case handshake sizes | accepted / `E_FRAME_TOO_LARGE`; 509 ≤ 4096 | ✓ |

**Counters (CT)**

| ID | Mutation / input | Expected | Design scratch |
|----|------------------|----------|---------|
| CT-01/02 | swapped, skipped, replayed frame | `E_FRAME_AUTH` after exactly one MAC per received frame (no counter search) | ✓ |
| CT-03 | MAC failure | `rx_counter` unchanged, FAILED, nothing sent | ✓ |
| CT-04 | counters per direction; unrelated to `seq` | 8/7 sent, 7/8 received; connector shutdown `seq` 1 at counter 6 | ✓ |
| CT-05/05b/06/07 | reserved counter: sender switches to `shutdown(limit)`; authenticated non-shutdown frame at counter `last` is fatal; bytes after it fatal (limit injected, TR-1) | `E_LIMIT` / `E_SEQ` | ✓ |
| CT-08/09 | another session (same `K`, other nonces); reflection both ways | `E_FRAME_AUTH` | ✓ |

**Transition (ST)**

| ID | Mutation / input | Expected | Design scratch |
|----|------------------|----------|---------|
| ST-01 | normal handshake: both latched, keys equal the vectors | ESTABLISHED | ✓ |
| ST-02/02b/03 | tag stripped after the latch; padded untagged frame; tagged frame where `auth` is expected | `E_BAD_FRAME` after 5 s / `E_FRAME_AUTH` / `E_AUTH` | ✓ |
| ST-04 | `auth` + first tagged frame in one write, **every split offset** and byte-wise | one single outcome: ESTABLISHED, frame accepted | ✓ |
| ST-05 | authenticated `hello` after the latch | `E_AUTH` | ✓ |
| ST-06 | `hello.v` = `[2]`, `[1,2]`, `[1]`, `[]` / `[3]`, `[2,3]` | `E_VERSION_UNSUPPORTED` / proceeds | ✓ |
| ST-07/08/11 | injected handshake error frame; rewritten `hello_ack`; forged `auth_ok` | FAILED, no parameter change, no retry, nothing sent, never ESTABLISHED | ✓ |
| ST-09/10 | latch one-way; no code path clears it | true | ✓ (static + 500 inputs) |

**Shutdown (SD)**

| ID | Scenario | Expected | Design scratch |
|----|----------|----------|---------|
| SD-01/02/03 | client-initiated, connector-initiated, simultaneous | both TERMINATED | ✓ |
| SD-04/04b | half-closed state: duplicate FIN / any frame; connector still answers its in-flight request in its own direction | `E_SEQ`; `ANSWERED_ERROR:E_CANCELLED` then both TERMINATED | ✓ |
| SD-05/05b/06 | bytes behind the FIN in the same read; after TERMINATED; stray byte in the same chunk as the FIN's last byte | `E_SEQ` / ignored+audited / `E_SEQ` | ✓ |
| SD-07/08 | shutdown with a request in flight (client / connector) | `E_CANCELLED` / `E_SHUTDOWN` response first | ✓ |
| SD-09 | request crossing the connector's shutdown | never executed; `ABORTED_SESSION_ENDED`; `unanswered`=1 | ✓ |
| SD-10a…e | EOF without FIN; mid-frame; after both FINs; after peer FIN before ours; our FIN never sent | abrupt causes `eof_before_fin`, `eof_mid_frame`, clean, `eof_before_local_fin`, `grace_expired` | ✓ |
| SD-11/12/13 | grace expiry at 5.0 s (not 4.9 s); send after our FIN; `shutdown` with invalid schema | FAILED / refused locally / not a FIN | ✓ |
| SD-14/15/16 | outstanding at failure; answered then abrupt end; audit privacy | `ABORTED_SESSION_FAILED`; stays `ANSWERED_OK`; no key/tag/payload in audit | ✓ |
| SD-X1…X4 | **exhaustive interleavings** (idle; request in transit; in flight; nothing sent) | 558 states, 82 terminal, all invariants hold | ✓ |

**I/O (IO) and attacks (MT)**

| ID | Scenario | Expected | Design scratch |
|----|----------|----------|---------|
| IO-01/03 | **chunked reads**: every 2-way split, byte-wise and random chunkings of the valid streams (≈ 2,550 splits + 600 random) and of all 223 attack streams (every 11th offset + byte-wise + random) | verdict identical to the straight-line receiver | ✓ |
| IO-02 | **MAC before parse**: parse calls = accepted frames (+1 for an authenticated malformed one) over all 223 attacks | equal | ✓ |
| IO-04/05 | **partial writes**: 1/3/7/8/39/40/100 bytes per call; **write failure after each of the 113 byte offsets** of a frame | identical bytes, graceful end; sender FAILED, counter consumed and never reused, peer accepts nothing | ✓ |
| IO-06 | **allocation bound**: refused header then 8 MiB of junk (buffer stays 8 bytes, peak < 256 KiB); `FFFFFFFF`; a frame of exactly cap bytes buffers ≤ 8+cap+32 | pass | ✓ |
| IO-07/08 | frame timer covers the tag (31 of 32 tag bytes stalled → `E_BAD_FRAME`; completed at 4.9 s → accepted); slow-loris on an established session | pass | ✓ |
| IO-09 | static: every authenticator comparison uses the constant-time primitive | pass (timing itself unmeasured, OE-2) | ✓ static |
| IO-10 | **parser state**: garbage injected between frames 1 and 2 (whole and byte-wise feeding); a caller that keeps asking after the error; no residue between consecutive frames | exactly the two earlier frames delivered, then the decoder stays dead (no resynchronisation); no residue | ✓ |
| MT-D1 | 223 stream attacks (flips, tag zero/strip/truncate, length changes, duplicate, swap, drop, replay, forge, truncate at each boundary, truncate mid-frame, garbage after FIN) | none `GRACEFUL`; nothing out of place accepted | ✓ |
| KY-01/02/03 | discovery record and key validation (14 cases); 2,000 simulated enables unique; key separation | pass | ✓ (model) |
| IP-P1 | two Python receivers (straight-line, incremental) agree on all 272 IP-01 cases whole and byte-wise | agree | ✓ |

---

## 14. Per-message authentication — normative text (Annex N, G1A.2)

This section is the normative text of `CCB-IPC/3`'s tagged framing, key schedule, counters, state machine and completion levels; it was designed and executed in [the R2 design document](G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md) (which also holds the design evidence, the IP-01 and PF-01 gates and the risk register) and implemented in the Python reference model at G1A.2. Where this section and §§1–13 appear to differ, this section wins and the difference is a defect to be reported. The decisions of [decision sheet 01](G1A2_PMA_R2_DECISION_SHEET_01.md) (O-1 … O-5, gaps b–e, O-9) are applied in N-7 step 5, N-8 and S-8 below; the amendments made while implementing are listed in [G1A2_PMA_EVIDENCE.md](G1A2_PMA_EVIDENCE.md) §2.

The words MUST, MUST NOT, SHOULD, MAY follow RFC 2119. Unchanged material (closed message schemas, canonical-JSON rules of PROTOCOL §5, class ceiling, request/response semantics, `seq` and replay rules, limits not mentioned here) remains as in `CCB-IPC/2` with `v` = 3. Annex N is written to be **self-contained for an independent implementer**: everything needed to reproduce the handshake values, the frames and the receiver verdicts of TV-03 … TV-09 (§12) is in this annex plus the canonical-JSON rule of N-1.

### N-1 Conventions

* `a ‖ b` concatenation of byte strings. `u32(n)` = 4 bytes big-endian; `u64(n)` = 8 bytes big-endian. `"X\0"` = ASCII text `X` followed by one 0x00 byte. `HMAC` = HMAC-SHA-256 (32-byte output). `SHA256` = SHA-256. `b64u` = base64url without padding, **canonical** (the unused trailing bits of the last character are zero; a decoder MUST re-encode and compare).
* **Canonical JSON** (PROTOCOL §5): UTF-8 without BOM; object keys sorted by Unicode code point; no insignificant whitespace; strings with the minimal JSON escapes and **non-ASCII characters emitted literally**; integers in base 10 without leading zeros or `+`; `true`/`false`/`null` lower-case; no floats in any message of this protocol. Writers MUST NOT escape printable ASCII (in particular `+`, `/`, `<`, `>`, `&`); a writer that does is non-conformant (it fails closed with `E_AUTH`).
* **Roles and directions.** The *client* is the Python MCP server; the *connector* runs inside AutoCAD. `c2s` = client → connector; `s2c` = connector → client. A *session* is one connection from the first byte to the end of its life; nothing survives a session (no resumption, no re-handshake, no rekeying).
* A *handshake frame* is one of `hello`, `hello_ack`, `auth`, `auth_ok`. A *tagged frame* is every other frame. `FIN` = a valid `shutdown` frame (N-10.4).

### N-2 Constants

| Name | Value | Remark |
|------|-------|--------|
| `MAGIC` | `43 43 42 33` (ASCII `CCB3`) | protocol version 3 |
| `HEADER_LEN` | 8 | magic ‖ length |
| `TAG_LEN` | 32 | full HMAC-SHA-256 output, never truncated |
| `HS_MAX_PAYLOAD` | 4096 | handshake frames only; largest values the closed schemas allow: `hello` 340, `hello_ack` 509, `auth` 153, `auth_ok` 199 bytes [V] |
| `MAX_PAYLOAD` | `limits.max_frame` from `hello_ack` (default 1,048,576) | tagged frames; the tag is **not** counted |
| `MAX_PAYLOAD_HARD` | 4,194,304 | never exceeded even if configured higher |
| `COUNTER_LAST` | 2³² − 1 = 4,294,967,295 | last counter value a direction can ever use; reserved for `shutdown` |
| `FRAME_TIMEOUT` | 5 s | first byte of a frame → last byte of its tag |
| `HANDSHAKE_TIMEOUT` | 5 s | from connect |
| `SHUTDOWN_GRACE` | 5 s | from the first `FIN` (sent or received) until both are exchanged |
| `KEY_LEN` | 32 | bytes of `K` |

### N-3 The key `K` — complete lifecycle

| ID | Rule |
|----|------|
| K-1 **Generation** | `K` is exactly 32 bytes obtained from the operating-system CSPRNG of the connector process (.NET `RandomNumberGenerator.GetBytes(32)`; model `secrets.token_bytes(32)`). It is generated **once per `CCB_ENABLE`**. It MUST NOT be derived from any password, time, pid, user input, file content or other value an observer could know or guess. If the CSPRNG call fails the enable fails closed (`E_INTERNAL`, audited, no listener). |
| K-2 **Entropy claim and sanity filter** | The claim is 256 bits. It cannot be tested; receivers apply a **sanity filter only**: exactly 32 decoded bytes, canonical `b64u`, and not a constant byte pattern (all bytes equal, e.g. 32 × `00` or 32 × `FF`) — probability 2⁻²⁴⁸ for a correct generator, so a hit means a defect or an attack and the record is refused (`E_CONNECTOR_UNAVAILABLE`). [V] KY-01 |
| K-3 **Storage** | `K` exists in exactly three places: the connector process memory, the client process memory (after reading the record), and the discovery record `%LOCALAPPDATA%\ClaudeCADBridge\run\connection.json` (current-user-only protected DACL, created with that DACL (not tightened afterwards), written atomically by temp file + replace in the same directory). It MUST NOT appear in any other file, environment variable, command line, registry value, log, audit record, error message, MCP tool result or clipboard. Derived values (`T`, proofs, `session_secret`, direction keys, tags) are equally never logged. [V] SD-16 (model audit). |
| K-4 **Discovery record** | `{"build":…,"key_b64u":<43 chars>,"pid":<acad pid>,"pipe":"ccb-v3-<16 hex>","started_utc":…,"v":3}`: exactly these members; any other member, `"v"` other than the integer 3, a `ccb-v2-` endpoint, a pid that is not alive, or a start time different from the process's own ⇒ the client ignores the record (`E_CONNECTOR_UNAVAILABLE`). [V] KY-01 |
| K-5 **Access boundary** | Readable by processes of the current user (the N-5 boundary, accepted). Not readable by other users (ACL). Never transmitted over the pipe. Never exposed to the LLM host: the client MUST NOT place `K` or any derived secret in an MCP result, error, log or prompt. Administrators/SYSTEM are out of scope (full compromise). |
| K-6 **Lifetime** | From `CCB_ENABLE` to `CCB_DISABLE`, idle auto-disable (default 60 min), connector exit or AutoCAD exit. The discovery record is deleted at each of these (best effort: the connector first overwrites its content with zero bytes, then deletes; storage-level remanence is a documented limit). The in-memory copy is cleared best-effort (managed memory may have been copied by the runtime — a documented limit). |
| K-7 **Rotation** | There is **no in-band rotation and no in-session rekeying**. Rotation = a new `CCB_ENABLE` cycle, which always generates a new `K` (K-1) and a new pipe name. The owner SHOULD disable and re-enable after any `frame_auth_failure` or suspected compromise. The connector does **not** rotate automatically on a frame-authentication failure (an in-path party without `K` could otherwise force rotation at will; rotation would not help against a party that has `K`). |
| K-8 **Reuse across enables** | A `K` MUST NOT be reused by a later enable, even after a crash. A record left by a crash is *stale*: clients ignore it (K-4); the next enable overwrites then replaces it; a dead run's `K` protects no live listener. |
| K-9 **Usage register** | `K` is used only as the HMAC key of exactly four computations: `proof_s`, `proof_c`, `ok_proof`, `session_secret` (labels `CCB3-S`, `CCB3-C`, `CCB3-OK`, `CCB3-SESSION`). It MUST NOT be used to MAC frames directly, as a cursor/audit/cache key, or by any other protocol. |
| K-10 **Session-key independence** | Every session derives fresh keys from `K` and the session transcript (N-5). Disclosure of one session's `session_secret` or direction keys does not reveal `K` (HMAC one-wayness [I]) and does not affect another session. |
| K-11 **Compromise assumptions** | (a) `K` disclosed to a same-user process (N-5): the attacker can complete handshakes and forge frames in both directions, including for recorded sessions (no forward secrecy; no confidentiality exists anyway). Integrity of future writes therefore never depends on this channel but on the human act inside AutoCAD (AD-11). (b) `K` disclosed to another user: ACL failure; owner disables and re-enables. (c) A session key disclosed: that session is compromised, nothing else. (d) Tags, proofs, transcripts are not secret. |
| K-12 **Exposure window** | `K` exists only while the connector is enabled; the default is disabled. |
| K-13 **Failure of the K-3 controls** | If the record cannot be created with the protected DACL, or cannot be written atomically, the enable fails closed and no listener is created. (OS behaviour: acceptance AC-34, tested at G2.) |

### N-4 Handshake (changes against `CCB-IPC/2` are limited to labels, version number and the final transition)

```
hello     C→S  {"client":{…},"id":…,"nonce_c":…,"type":"hello","v":[3],"want_class":…}      (untagged frame)
hello_ack S→C  {…,"proof_s":…,"session_id":…,"type":"hello_ack","v":3}                          (untagged frame)
auth      C→S  {"id":…,"proof_c":…,"session_id":…,"type":"auth"}                                 (untagged frame)
auth_ok   S→C  {"audit_head":…,"id":…,"ok_proof":…,"type":"auth_ok"}                             (untagged frame; LAST untagged frame)
T        = SHA256( "CCB3-TRANSCRIPT\0" ‖ u32(|H|) ‖ H ‖ u32(|A|) ‖ A )   H = canon(hello), A = canon(hello_ack without proof_s)
proof_s  = HMAC(K, "CCB3-S\0"  ‖ T ‖ u32(pid_connector) ‖ u32(pid_client))
proof_c  = HMAC(K, "CCB3-C\0"  ‖ T ‖ proof_s ‖ u32(pid_client) ‖ u32(pid_connector))
ok_proof = HMAC(K, "CCB3-OK\0" ‖ T ‖ proof_s ‖ proof_c)
```
`hello.v` is a list of integers; the connector selects the highest value it also supports; the **only** supported value is 3; `[2]`, `[1,2]`, `[1]`, `[]` fail with `E_VERSION_UNSUPPORTED`; `[2,3]` selects 3. Pids are the values observed from the operating system. Verification order: the client verifies `proof_s` in constant time **before** sending `auth`; the connector verifies `proof_c` in constant time before it emits `auth_ok`; the client verifies `ok_proof` before it considers the session established. Failure ⇒ N-10.2 (T-6). A `hello`, `hello_ack`, `auth` or `auth_ok` received as a *tagged* frame is `E_AUTH`, fatal.

### N-5 Session key schedule and label register

```
session_secret = HMAC(K,              "CCB3-SESSION\0" ‖ T ‖ proof_s ‖ proof_c)
K_c2s          = HMAC(session_secret, "CCB3-KEY-C2S\0" ‖ 0x01)
K_s2c          = HMAC(session_secret, "CCB3-KEY-S2C\0" ‖ 0x01)
```
`K_c2s` protects frames the client sends; `K_s2c` frames the connector sends. The trailing `0x01` is the single expand block (kept so that a future extension to more output bytes does not change these values).

| Label | Key | Other inputs | Output use |
|-------|-----|--------------|-----------|
| `CCB3-TRANSCRIPT\0` | — (SHA-256, unkeyed) | `len(H)`, `H`, `len(A)`, `A` | `T` |
| `CCB3-S\0` | `K` | `T`, both pids | `proof_s` |
| `CCB3-C\0` | `K` | `T`, `proof_s`, both pids (role order) | `proof_c` |
| `CCB3-OK\0` | `K` | `T`, `proof_s`, `proof_c` | `ok_proof` |
| `CCB3-SESSION\0` | `K` | `T`, `proof_s`, `proof_c` | `session_secret` |
| `CCB3-KEY-C2S\0` | `session_secret` | `0x01` | `K_c2s` |
| `CCB3-KEY-S2C\0` | `session_secret` | `0x01` | `K_s2c` |
| `CCB3-FRAME\0` | `K_c2s` or `K_s2c` | counter, length, payload | frame tag |

All labels are distinct, NUL-terminated and carry the protocol version; no label is a prefix of another.

### N-6 Exact byte-level frame format

**Handshake frame (untagged)** — `hello`, `hello_ack`, `auth`, `auth_ok` only:
```
offset 0      4 bytes  magic    43 43 42 33
offset 4      4 bytes  length   N = number of payload bytes, unsigned big-endian
offset 8      N bytes  payload  one canonical-JSON object, UTF-8
total length  8 + N
```
**Tagged frame** — every frame after the transition (N-10.2):
```
offset 0      4 bytes  magic    43 43 42 33
offset 4      4 bytes  length   N (payload bytes only; excludes header and tag)
offset 8      N bytes  payload  one canonical-JSON object, UTF-8
offset 8+N    32 bytes tag      HMAC(K_dir, "CCB3-FRAME\0" ‖ u64(counter) ‖ u32(N) ‖ payload)
total length  40 + N
```
`counter` is **not transmitted** (N-9). `u64(counter)` always has its upper four bytes zero (the counter never exceeds 2³² − 1).

| ID | Rule |
|----|------|
| F-1 | The magic is validated **incrementally**: the first received byte that differs from `CCB3` yields `E_BAD_FRAME` (fatal). `CC` followed by end of stream is an incomplete frame (abrupt end, N-10.5), not a bad magic. |
| F-2 | `N` is read as an unsigned 32-bit integer from the header. **`N = 0` ⇒ `E_BAD_JSON` (fatal), decided from the header; no further byte is read.** (`N` = 1 is read and, after authentication, fails strict JSON with `E_BAD_JSON`.) |
| F-3 | `N` greater than the cap in force — `HS_MAX_PAYLOAD` for handshake frames, `min(MAX_PAYLOAD, MAX_PAYLOAD_HARD)` for tagged frames — ⇒ `E_FRAME_TOO_LARGE` (fatal), decided **from the header, before any body byte is stored**. A header of `FF FF FF FF` is 4 GiB and is refused. `N` equal to the cap is valid. |
| F-4 | A tagged frame occupies exactly `40 + N` bytes. The reader MUST obtain all `N + 32` bytes (it may time out, F-6) before judging the tag. |
| F-5 | The tag is compared in constant time (`hmac.compare_digest`, .NET `CryptographicOperations.FixedTimeEquals`) against the value computed from the **exact received bytes** and the receiver's current counter. Mismatch ⇒ `E_FRAME_AUTH` (fatal). |
| F-6 | The 5 s `FRAME_TIMEOUT` runs from the first byte of a frame to the last byte of its tag; expiry ⇒ `E_BAD_FRAME` (fatal). A frame that completes before expiry is accepted. |
| F-7 | After any fatal error the decoder is dead; no byte is consumed, no resynchronisation is attempted, nothing is sent. |
| F-8 | A **sender** MUST write each frame completely and in counter order (W-1 … W-3, N-9). A payload above the cap in force is never sent; the local call fails (`E_FRAME_TOO_LARGE`) and, for a result, the connector answers `E_LIMIT` instead. |

### N-7 Receiver algorithm for a tagged stream (order of verdicts)

For every frame, in this order, and **lazily** (a frame is examined only when the session asks for the next frame, under the mode in force at that moment — this is what makes the verdict independent of how bytes were chunked, and what lets bytes that arrive in the same read as `auth_ok` be interpreted by the new mode):

1. **Magic** (F-1) → `E_BAD_FRAME`.
2. Wait for the 8 header bytes; **length** (F-2, F-3) → `E_BAD_JSON` / `E_FRAME_TOO_LARGE`.
3. Obtain `N + 32` bytes (timeout F-6).
4. **Tag** (F-5) with the receive counter → `E_FRAME_AUTH`. On success the receive counter advances by one; on failure it does not (the session is dead).
5. **Only now** decode the payload with the strict decoder → `E_BAD_JSON` for invalid UTF-8, a BOM, a duplicate or illegal key (`[a-z0-9_]{1,32}`), `NaN`/`Infinity`, **any number token that is not an integer** (`1.5`, `1e3`, `3.0`, `-0.0`), an integer longer than 20 digits, a lone surrogate, and a top level that is not an object. A receiver does **not** require canonical encoding (the tag already authenticates the exact bytes). The limits L-06…L-08 (depth 16, string 65,536, array 10,000) are `E_SCHEMA`, **non-fatal**, and therefore outside the stream receiver `RX`.
6. If the counter just used equals `COUNTER_LAST` and the message is not a valid `shutdown` → `E_LIMIT` (fatal).
7. Schema, direction, `seq`, replay, class and tool checks exactly as `CCB-IPC/2` (these keep their own codes and fatality). A *valid `shutdown`* is the FIN (N-10.4).

**Allocation bound.** Before step 2 completes nothing beyond the 8 header bytes is stored; afterwards at most `N + 32 ≤ cap + 32` bytes belong to the frame under construction. A decoder therefore never holds more than `8 + cap + 32` bytes for one frame (plus the transport's own read buffer). For handshake frames the bound is `8 + 4096`.

### N-8 The stream receiver `RX` (the function IP-01 reproduces)

`RX(key, bytes, sender, cap, last)` models one direction of an established session. `sender` ∈ {`client`,`connector`}; `cap` defaults to 1,048,576 and its first operation is `cap = min(cap, 4194304)`; `last` defaults to `COUNTER_LAST` (it is a parameter only so that the boundary can be tested, TR-1). It returns the list of SHA-256 digests (lower-case hex) of the **payload bytes** (not of a re-encoding) of the frames it **accepted** — the stream digest of a conversation is likewise the SHA-256 of the concatenated frames in order — and a terminal `(verdict, cause)`:

```
cap = min(cap, 4194304); counter = 0; accepted = []
loop:
  if no bytes remain:                                   return ABRUPT / eof_before_fin
  compare the available prefix (≤ 4 bytes) with "CCB3"; mismatch:           return E_BAD_FRAME
  if fewer than 8 bytes remain:                         return ABRUPT / eof_mid_frame
  N = u32 at offset 4;  N = 0: return E_BAD_JSON;  N > cap: return E_FRAME_TOO_LARGE
  if fewer than 8 + N + 32 bytes remain:                return ABRUPT / eof_mid_frame
  tag mismatch for (key, counter, N, payload):          return E_FRAME_AUTH
  used = counter; counter = counter + 1
  strict decode of the payload fails:                   return E_BAD_JSON
  if used = last and the message is not a valid shutdown for `sender`: return E_LIMIT
  append SHA256(payload) to accepted
  if the message is a valid shutdown for `sender`:
        if bytes remain after this frame:               return E_SEQ / bytes_after_fin
        else                                            return GRACEFUL
```
A *valid `shutdown` for `sender`* has exactly the members `id` (UUID version 4 text: `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`), `reason`, `seq` (an integer in [1, 2³¹ − 1]), `type` = `"shutdown"`, `v` = the integer token 3; `reason` ∈ {`exit`,`fault`,`limit`} when `sender` = client and ∈ {`disabled`,`exit`,`fault`,`limit`} when `sender` = connector. Any other `shutdown`-typed message — including one whose `reason` is not a string (a list, object, number, `null` or boolean), which never raises — is an ordinary message with a schema error (non-fatal, not a FIN); at the reserved counter it is the test "valid shutdown for `sender`", **not** the `type` field, that decides (O-9). `RX` deliberately ignores every other schema rule — including `seq` continuity and replay, which only a session judges (N-10.4 S-16). **Chunking invariance:** feeding the same bytes in any sequence of chunks MUST give the same result as feeding them whole.

### N-9 Counters

| ID | Rule |
|----|------|
| C-1 **Scope** | Two independent counters per session: `tx_counter` and `rx_counter` per endpoint. The client's `tx_counter` pairs with the connector's `rx_counter` (key `K_c2s`) and vice versa (`K_s2c`). They are unrelated to the message field `seq` (for example a connector `shutdown` has `seq` = 1 at counter 6, [V] CT-04). |
| C-2 **Initialisation** | Both counters are 0 at the instant of the transition (N-10.2). The first tagged frame in each direction uses counter 0. Handshake frames consume no counter. Counters are never persisted or carried to another session. |
| C-3 **Advancement** | The sender consumes counter `i` when it **produces** frame `i` (assigns it and builds its bytes) and increments by exactly one; it is never reused, never skipped and never rolled back, even if the write later fails (a write failure ends the session, N-10.5). The receiver increments only after a tag verified. |
| C-4 **No search** | A receiver computes exactly **one** tag per received frame, for exactly its current `rx_counter`. It MUST NOT try neighbouring counters, accept a window, or "resynchronise". [V] CT-01 (one MAC computation per frame; defect D08 is killed). |
| C-5 **Range** | `0 ≤ counter ≤ COUNTER_LAST`. No implementation can produce a tag for 2³² or more (`u64(2³²)` is rejected by the tag function) [V] VR-07. There is no wrap-around because no frame can follow counter `COUNTER_LAST`. |
| C-6 **Reserved slot** | Ordinary frames use counters ≤ 2³² − 2. Counter 2³² − 1 is reserved for `shutdown`. A sender whose next counter is 2³² − 1 MUST send `shutdown` (reason `limit`) instead of any other frame and then follows N-10.4. A receiver that authenticates a non-`shutdown` frame at counter 2³² − 1 ends with `E_LIMIT`. [V] CT-05, CT-05b, CT-06 |
| C-7 **Failure** | Any verdict other than "accepted" is fatal and permanent: counters are discarded with the session. A MAC failure does not advance `rx_counter`, sends nothing and is audited with the counter value only. [V] CT-03 |
| C-8 **A reordered, replayed, dropped, duplicated or injected frame** is indistinguishable from a forged one and all give `E_FRAME_AUTH`; this is intended (no oracle). [V] 223 attacks. |
| C-9 **New session** | Fresh nonces ⇒ new `T` ⇒ new keys ⇒ counters restart at 0; frames of another session fail in both directions. [V] CT-08 |

**Writer discipline (W).** W-1 one writer per direction: counter assignment and the enqueue of the finished frame into the single outgoing byte queue are **one atomic step** (a lock or a single-threaded actor), so frames reach the transport in counter order. W-2 a frame is written completely; a short write is continued from the same byte; a write failure ends the session. W-3 the state transitions of N-10 and the writer are serialised (no shutdown racing a response). Real threading is not covered by the scratch model: **OE-15**.

### N-10 Session state machine

**N-10.1 State variables (per endpoint).** `phase` ∈ {`HANDSHAKE`, `ESTABLISHED`, `TERMINATED`, `FAILED`}; in `ESTABLISHED`: `tx` ∈ {`OPEN`, `FIN_SENT`} and `rx` ∈ {`OPEN`, `FIN_RECEIVED`}. Handshake sub-states — client: `INIT → AWAIT_ACK → AWAIT_AUTH_OK`; connector: `AWAIT_HELLO → AWAIT_AUTH`.

**N-10.2 Irreversible transition** (requirement 6).

| ID | Rule |
|----|------|
| T-1 | The transition `HANDSHAKE → ESTABLISHED` is a **local, one-way latch**. Connector: atomically with emitting `auth_ok` (after `proof_c` verified). Client: when `ok_proof` has verified. It cannot be set by any received byte except through those verifications and can never be cleared. |
| T-2 | From the latch on, **every** frame the endpoint sends and receives is a tagged frame under N-6/N-7. Keys are derived at that moment (N-5) and are never changed. |
| T-3 | No field of any message, header, capability, version list or error can switch tagging off, defer it or choose a "no MAC" mode. There is no such mode. Static check [V] ST-10; behavioural [V] ST-09 (500 random inputs never clear the latch; a second activation raises). |
| T-4 | The only supported `v` is 3 and the only magic is `CCB3`. No negotiation can select 2 or 1 [V] ST-06; a peer using `CCB2`/`CCB1` fails at the first bytes (`E_BAD_FRAME`). |
| T-5 | An untagged frame after the latch fails: with fewer than `40 + N` bytes it waits and is ended by `FRAME_TIMEOUT` (`E_BAD_FRAME`) [V] ST-02; padded to `40 + N` bytes it fails the tag (`E_FRAME_AUTH`) [V] ST-02b. A tagged frame where a handshake frame is expected is refused (`E_AUTH`/framing error) [V] ST-03. |
| T-6 | **No fallback.** A failed handshake or a failed session is never retried with different parameters: an `error` frame received during the handshake is untrusted and informational; the client ends the attempt (`E_AUTH`), changes no parameter, and re-reads `connection.json` only through the normal back-off (PROTOCOL §8.4). [V] ST-07, ST-08, ST-11 (forged `auth_ok` never establishes). |
| T-7 | **Pipelining tolerance (deterministic).** A client MUST NOT send anything after `auth` until it has verified `auth_ok`. A connector does not detect a client that does; because decoding is lazy (N-7), bytes already buffered behind `auth` are interpreted under the mode in force when they are examined, i.e. as tagged frames after the connector has emitted `auth_ok`. Result: a correctly tagged first frame is accepted, anything else fails — **identically for every chunking** [V] ST-04 (every split offset and byte-wise). |
| T-8 | Handshake-type messages after the latch ⇒ `E_AUTH` fatal [V] ST-05. |
| T-9 | Disclosure: before the latch no response body is sent for any failure (no oracle); after the latch a fatal error also sends nothing. |

**N-10.3 Established-phase events and their effect** (rows verified in the reference model; the IDs are those of the matrix in §13.2).

| Event | Condition | Action | Next |
|-------|-----------|--------|------|
| `local_shutdown(reason)` | tx OPEN | connector with a request in flight: first send that request's response `E_SHUTDOWN`; send `shutdown` at the next counter; start the grace timer if not running | tx FIN_SENT; if rx FIN_RECEIVED → TERMINATED |
| `rx valid shutdown` | rx OPEN | (a) if **any byte is already buffered behind it** → FAILED `E_SEQ` / `bytes_after_fin`; (b) rx FIN_RECEIVED, start grace timer; (c) obligations (O-2, O-3); (d) if tx OPEN send own `shutdown` within the grace; | if tx FIN_SENT → TERMINATED |
| `rx bytes` | rx FIN_RECEIVED, not yet TERMINATED | FAILED `E_SEQ` / `bytes_after_fin`, nothing sent | FAILED |
| `rx bytes` | TERMINATED | not examined; audited `bytes_after_end` | TERMINATED |
| `rx request` | connector, tx FIN_SENT | discarded, **never executed**, audited `request_discarded`; no reply possible | unchanged |
| `rx ping` | tx FIN_SENT | not answered | unchanged |
| `local send` | tx FIN_SENT or phase ≠ ESTABLISHED | refused locally, no bytes | unchanged |
| `EOF` | HANDSHAKE | FAILED `E_AUTH` (`eof_during_handshake`) | FAILED |
| `EOF` | ESTABLISHED (not TERMINATED) | FAILED; audited `abrupt_end` with cause `eof_mid_frame` (bytes of an incomplete frame buffered) / `eof_before_local_fin` (rx FIN_RECEIVED) / `eof_before_fin` | FAILED |
| `EOF` | TERMINATED | clean | TERMINATED |
| timer | frame older than 5 s | FAILED `E_BAD_FRAME` | FAILED |
| timer | handshake older than 5 s | FAILED `E_AUTH` | FAILED |
| timer | grace (5 s) expired, not TERMINATED | FAILED `abrupt_end` / `grace_expired` | FAILED |
| write failure | any | FAILED `abrupt_end` / `transport_error`; the consumed counters stay consumed | FAILED |
| MAC / framing / JSON failure | any | FAILED with the code; nothing is sent | FAILED |

**N-10.4 `shutdown` and the half-close rules.** `shutdown` is valid in **both** directions (PROTOCOL §5 is amended: it was connector → client only). Message: `{"id":<uuid4>,"reason":<enum>,"seq":<int>,"type":"shutdown","v":3}`; `reason` per N-8; `seq` follows the sender's normal rules. Sending `shutdown` ends the sender's direction: it is the **last frame** the sender ever sends. The pair of directions behaves like two independent half-pipes:

| ID | Rule |
|----|------|
| S-1 | Graceful end = both directions ended by a valid `shutdown` (both FINs) — in either order, or simultaneously. There is no tie-break and no role asymmetry. [V] SD-01, SD-02, SD-03, exhaustive SD-X1…X4 |
| S-2 | **Half-close.** After `FIN_RECEIVED` an endpoint may keep sending (it owes its own FIN); after `FIN_SENT` it keeps receiving until the peer's FIN. [V] SD-04b |
| S-3 | **Duplicate `shutdown`, or any frame, after a FIN** is fatal `E_SEQ` (cause `bytes_after_fin`); the receiver does not compute a MAC for it. [V] SD-04, SD-05 |
| S-4 | Bytes buffered behind a `shutdown` are judged **before** the receiver replies or terminates. [V] SD-05, SD-06; mutation M25 of the G1A.2 harness |
| S-5 | **Simultaneous shutdown**: each endpoint's FIN is an independent frame in its own counter space; crossing in flight is normal. [V] SD-03, SD-X1…X4 |
| S-6 | An endpoint that receives a FIN MUST send its own within `SHUTDOWN_GRACE`; the first FIN (sent or received) starts the grace timer. Expiry ⇒ abrupt end. [V] SD-10e, SD-11 |
| S-7 | The side that sent a FIN MUST keep the transport open until the peer's FIN or the grace expiry (a named pipe has no half-close; closing early is an abrupt end for the peer). [V] SD-10d |
| S-8 | `shutdown` with an invalid schema (extra member, wrong `v`, `seq` 0, non-UUIDv4 `id`, or a `reason` not allowed for the sender such as `disabled` from the client) is **not** a FIN: schema error, audited, non-fatal; the stream continues. [V] SD-13, 6 IP-01 cases |
| S-9 | After `FIN_SENT` no frame (ping, response, cancel, request) is sent; a local attempt is refused with no bytes. [V] SD-12 |
| S-10 | **Reserved counter**: `shutdown` is the only frame that may use counter 2³² − 1 (C-6). [V] CT-05 |
| S-11 | `reason` `limit` is sent only for counter exhaustion; `disabled` only by the connector (human disable or idle auto-disable). |
| S-12 | **Abrupt end is an audited event, not an error code on the wire**: EOF, timeout or write failure without both FINs. It can be a crash or an attack (truncation); it is recorded identically and the session is FAILED. [V] SD-10a…e |
| S-13 | Bytes that arrive **after** the session is `TERMINATED` are not examined (the transport is being closed); they are audited. The stream receiver `RX`, which judges a whole direction in isolation, still treats bytes after a FIN as `E_SEQ`. |
| S-14 | Heartbeat: no `ping` is sent after `FIN_SENT`; a silent peer after our FIN is covered by the grace timer. |
| S-15 | **Read-only violation.** After `E_UNEXPECTED_MODIFICATION` the connector answers the request with that code (O-1), disables itself and sends `shutdown(fault)`; it does not close silently, so the client learns the outcome and the end from authenticated frames. |
| S-16 | **A FIN at the session level.** A connector takes a `shutdown` as a FIN only if it also passes the checks it applies to every message it receives (N-7 step 7): `seq` = last accepted + 1, otherwise `E_SEQ` (fatal, nothing sent); and an `id` not used before in the session, otherwise `E_REPLAY` (non-fatal, answered, **not** a FIN, the stream continues). The stream receiver `RX` (N-8) judges neither: a `shutdown` with an unexpected `seq` is a valid FIN of a stream. The client does not track the connector's own `seq` (as in `CCB-IPC/2`) and judges a connector FIN by its schema. |

**N-10.5 Failure.** `FAILED` is terminal. Nothing is ever sent after a fatal error (no error frame, no shutdown). Every request still outstanding resolves as `ABORTED_SESSION_FAILED` (N-11); the connector abandons any in-flight work (as PROTOCOL §8.3).

### N-11 Transport completion versus application completion (requirement 5)

| Level | Event | Proves | Does NOT prove |
|-------|-------|--------|----------------|
| L0 | write returned | bytes left the process | delivery, ordering, anything |
| L1 | frame **authenticated** (tag verified at the right counter) | integrity, origin (a holder of the session key) and order of the bytes within this session | that the message is well-formed or sensible |
| L2 | message **accepted** (strict JSON, schema, `seq`, replay, class) | well-formedness and policy admission | that any work happened |
| L3 | request **completed**: an authenticated `response` with the request's `id` and `seq` | the connector *asserts* an outcome (`ok` or an error code) | what happened in the drawing (that is the connector's audit and, later, AutoCAD state) |
| L4 | session **ended gracefully** (both FINs) | neither direction was truncated | that any request completed (a request can be unanswered — see outcomes) |
| L5 | effect in the drawing | out of band (audit chain, AutoCAD state) | — (never inferable from L1…L4) |

**Request outcomes at the client** — exactly one per request, set at most once: `ANSWERED_OK`; `ANSWERED_ERROR(code)`; `ABORTED_SESSION_ENDED` (the peer's FIN arrived without a response — *outcome unknown*); `ABORTED_SESSION_FAILED` (the session failed before a response — *outcome unknown*). An outcome never changes afterwards: an answered request stays `ANSWERED_OK` if the session later ends abruptly [V] SD-15.

| ID | Obligation |
|----|-----------|
| O-1 | The connector sends **exactly one response** (result or error) for every request it admitted, **before** its own FIN, unless the session FAILED. With a request in flight at a local shutdown the response is `E_SHUTDOWN`. [V] SD-08 |
| O-2 | When the client's FIN arrives while a request is in flight, the connector aborts it at the next slice (≤ 200 ms) and answers `E_CANCELLED`, then sends its FIN (so the 5 s grace is never defeated by the 60 s request deadline). [V] SD-07, SD-04b |
| O-3 | When the connector's FIN arrives and a request is unanswered the client records `ABORTED_SESSION_ENDED` and audits the count (`unanswered`). [V] SD-09 |
| O-4 | A request that reaches the connector after the connector's FIN is **never executed**. [V] SD-09, exhaustive SD-X1…X4 (no request executed in any interleaving after a FIN) |

*Gate for the future approval protocol (not defined here):* an `ABORTED_*` outcome is harmless for READ (idempotent re-issue with a new id, PROTOCOL §8.6) but is an **outcome-unknown** condition for any state-changing class; the reconciliation procedure (how a client learns whether a COMMIT executed) MUST be designed before PROPOSE/COMMIT (risk R2-08).

### N-12 Errors, audit and disclosure

* New stable code **`E_FRAME_AUTH`** — "Frame authentication failed." — connection-fatal, never sent on the wire (audit only). Existing codes keep their meaning; `E_SEQ` additionally covers bytes after a FIN; `E_LIMIT` (fatal) additionally covers a non-`shutdown` frame at the reserved counter; `E_BAD_JSON` additionally covers `N = 0`, floats and a top level that is not an object.
* Audit events (metadata only; the allow-list of `audit.py` gains the event types and the fields `code`, `cause`, `counter`, `rx_counter`, `tx_counter`, `unanswered`, `reason`): `session_start`, `session_end{result, code?, cause?, rx_counter?, tx_counter?, unanswered?}`, `frame_auth_failure{counter}`, `abrupt_end{cause, rx_counter, tx_counter}`, `shutdown_sent{reason}`, `shutdown_received`, `schema_error{code}`, `request_discarded{cause}`, `bytes_after_end`. Never: payload, tag, key, transcript, proof.

### N-13 Testability requirements (what the Python model exposes so that the matrix of §13.2 can be implemented)

TR-1 the counter limit `last`, the caps and the grace/timeouts are constructor parameters (never reachable from the wire, a message, or a configuration file) · TR-2 injectable clock · TR-3 injectable transport chunking and short-write behaviour · TR-4 injectable deterministic randomness · TR-5 an observable MAC-computation counter and parse-call counter (to prove C-4 and MAC-before-parse) · TR-6 audit sink hook · TR-7 the half-closed state can be held (the automatic FIN reply can be deferred) so that S-2/S-3 are testable.
