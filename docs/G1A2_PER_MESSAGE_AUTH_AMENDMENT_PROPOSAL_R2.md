# Per-message authentication amendment — REVISION 2 (R2) — proposal, DESIGN ONLY

**Status: PROPOSED (R2) — owner decision recorded 2026-12-01: D1–D9 ACCEPTED IN PRINCIPLE, WITH CONDITIONS (§15.1). Nothing in this document is implemented. G1A.2 is NOT authorised.** Prepared 2026-12-01 on branch `proposal/per-message-authentication` after the owner's engineering review decision **"ACCEPT WITH CHANGES — DESIGN REVISION REQUIRED"** on revision 1 ([R1, commit `bde1da2`](G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL.md), now superseded and kept unchanged for history). The accepted specification ([AUTOCAD_CONNECTOR_PROTOCOL.md](AUTOCAD_CONNECTOR_PROTOCOL.md), `CCB-IPC/2`), the Python model (`src/`) and its tests (`tests/`) are **unchanged**; this revision adds documentation and scratch evidence only. No transport, pipe, socket, listener, persistence, .NET, AutoCAD, DWG/DXF, PROPOSE/COMMIT, MCP tool, capability-flag, Claude-configuration, permission or runtime change is made or implied, and **no new import or dependency** is needed (`hmac`, `hashlib`, `struct` only). No branch is merged into `main`.

**Evidence labels.** **[V]** verified by execution in the scratch reference of this revision (`docs/audit/pma_r2_evidence/`, commands in §9) · **[D]** documented in an existing repository document · **[I]** my inference · **[U]** unverified. **Independence warning:** the specification text, the Python model, the scenarios, the vectors *and* the Node.js cross-check were all written by the same author (Claude). Agreement between them proves internal consistency, not correctness; that is the reason for milestone **IP-01** (§10).

---

## 1. What changed since R1, and how each owner requirement is answered

| # | Owner requirement (condensed) | Where answered | Result |
|---|-------------------------------|----------------|--------|
| 1 | Define `K` completely: generation, entropy, storage, access, rotation, compromise | Annex N-3 (K-1 … K-13), §6 | defined; model-level checks [V] (KY-01..03); OS/ACL behaviour **[U]** until G2 |
| 2 | Exact binary frame format: length semantics, tag size, max payload, empty payload, magic validation, malformed-frame behaviour | Annex N-2, N-6, N-7 | exact offsets and verdict order; 13 frame rows [V] |
| 3 | Counter initialisation, advancement, overflow, failure semantics per direction | Annex N-9 | counter 0 at the latch, consumed at production, reserved last slot, no search; 10 rows [V] |
| 4 | Complete authenticated-shutdown state machine: simultaneous, half-close, outstanding requests, duplicate, frames after | Annex N-10 | state tables; **exhaustive interleaving exploration: 4 scenarios, 558 states, all end gracefully, no violation** [V] |
| 5 | Transport completion vs application completion | Annex N-11 | six completion levels (L0–L5); four request outcomes; obligations O-1 … O-4 [V] |
| 6 | Handshake → authenticated is an irreversible local transition; no peer-controlled downgrade | Annex N-10.2 (T-1 … T-9) | one-way latch decided by local events only [V] |
| 7 | Chunked-read, partial-write, parser-state, allocation-bound, concurrent-shutdown tests | §8 (groups IO, SD-X, FM), Annex N-13 | all designed **and executed on the scratch model** [V]; permanent tests are G1A.2 |
| 8 | Independent verification milestone IP-01 | §10 + `docs/audit/pma_r2_evidence/ip01/` | plan, blind inputs (272 receiver cases), comparator; **not yet executed by anyone independent** |
| 9 | Keep the flaky-test investigation separate | §14 (FT-01) | untouched; no test or source file is changed |
| 10 | Protocol freeze gate after G1A.2 and IP-01, before G1B | §11 (PF-01) | seven criteria + change control |

Scope restrictions of the decision are respected: no G1A.2, no change to source, tests, accepted protocol vectors or runtime configuration; no merge; no pipe/socket/listener; no .NET; no AutoCAD; no DWG/DXF; no MCP tool or flag change; no G1B/G2. (The *proposed* vectors of §7 live only in this document and the scratch folder.)

### 1.1 Defects and gaps in R1 that executing the design exposed (self-critique)

| ID | Finding | Consequence in R2 |
|----|---------|-------------------|
| F-1 | R1's vector stream had the **client** send `shutdown`, but the accepted specification only defines `shutdown` connector → client | `shutdown` becomes valid in both directions with direction-specific `reason` sets (Annex N-10.4) |
| F-2 | R1 left "frames/bytes after `shutdown`" and half-close undefined | defined (N-10.4, rules S-1 … S-14) and explored exhaustively |
| F-3 | Executing the first version of the state machine showed that if the automatic reply completes the session **before** bytes buffered behind the peer's `shutdown` are judged, trailing bytes in the same read are silently ignored (scenario SD-05) | rule S-4: the buffer behind a `shutdown` is judged **before** any reply or termination [V]; bytes after `TERMINATED` are not examined (S-13) |
| F-4 | Defect injection (§9.3) showed that **scenario tests alone cannot detect a tag that silently omits the length or the domain label**: sender and receiver share the same function (circular) | known-answer pins (scratch row VR-08) are mandatory; they are the only kill for those two defects |
| F-5 | In `CCB-IPC/2` the pre-authentication frame cap equals the negotiated `max_frame` (up to 4 MiB) | handshake frames get their own cap of **4096** bytes (measured worst case 521) |
| F-6 | R1 said the in-path attacker is "High if in scope" without examining when that attacker can exist | §6.2 enumerates scenarios; the amendment is justified as defence in depth, and declining it remains defensible |
| F-7 | The key was specified only as "32-byte per-run key"; discovery `"v":2` / `ccb-v2-` | complete lifecycle K-1 … K-13; discovery `"v":3` / `ccb-v3-`; degenerate-key refusal |

---

## 2. Design principles (normative consequences are in Annex N)

1. **Local state decides.** Whether a frame is tagged is decided only by the receiver's own state — never by a header bit, a message field, a capability or a version string.
2. **Decide before buffering.** Every size and magic verdict is taken from the 8-byte header before any body byte is stored.
3. **MAC before parse.** The JSON parser, the schema validators and the application see only authenticated bytes after the transition.
4. **One verdict per byte stream.** The verdict (accepted frames and terminal result) is a function of the bytes and of timer events only — never of how a transport chunked them.
5. **Fail closed, fail silent.** A fatal error ends the session at once and sends nothing; no counter is "re-synchronised", searched or skipped.
6. **No negotiation of security.** There is exactly one wire version; no capability can weaken it; version 2 and version 1 are withdrawn with no fallback.
7. **Consume at production.** A counter value is consumed when the frame is produced and never reused, even if the write later fails.
8. **Transport completion is not application completion.** A valid tag proves integrity and order of bytes; it does not prove that a request completed or that a drawing changed.
9. **Counted, bounded, observable.** Every limit is a named constant; every anomaly is an audited, content-free event.

---

## 3. Annex N — normative text (proposed; replaces/extends PROTOCOL §1–§5, §8, §9, §12, §13 when G1A.2 is authorised)

The words MUST, MUST NOT, SHOULD, MAY follow RFC 2119. Unchanged material (closed message schemas, canonical-JSON rules of PROTOCOL §5, class ceiling, request/response semantics, `seq` and replay rules, limits not mentioned here) remains as in `CCB-IPC/2` with `v` = 3. Annex N is written to be **self-contained for an independent implementer**: everything needed to reproduce the handshake values, the frames and the receiver verdicts of §7 is in this annex plus the canonical-JSON rule of N-1.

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
| `HS_MAX_PAYLOAD` | 4096 | handshake frames only; measured worst case under the closed schemas: `hello` 340, `hello_ack` 521, `auth` 153, `auth_ok` 199 bytes [V] |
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
5. **Only now** decode the payload with the strict decoder (UTF-8, no BOM, unique keys, no `NaN`/`Infinity`, top level an object; PROTOCOL L-06…L-11) → `E_BAD_JSON`.
6. If the counter just used equals `COUNTER_LAST` and the message is not a valid `shutdown` → `E_LIMIT` (fatal).
7. Schema, direction, `seq`, replay, class and tool checks exactly as `CCB-IPC/2` (these keep their own codes and fatality). A *valid `shutdown`* is the FIN (N-10.4).

**Allocation bound.** Before step 2 completes nothing beyond the 8 header bytes is stored; afterwards at most `N + 32 ≤ cap + 32` bytes belong to the frame under construction. A decoder therefore never holds more than `8 + cap + 32` bytes for one frame (plus the transport's own read buffer). For handshake frames the bound is `8 + 4096`.

### N-8 The stream receiver `RX` (the function IP-01 reproduces)

`RX(key, bytes, sender, cap, last)` models one direction of an established session. `sender` ∈ {`client`,`connector`}; `cap` defaults to 1,048,576 (clamped to 4,194,304); `last` defaults to `COUNTER_LAST` (it is a parameter only so that the boundary can be tested, TR-1). It returns the list of SHA-256 digests (lower-case hex) of the payloads it **accepted** and a terminal `(verdict, cause)`:

```
counter = 0; accepted = []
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
A *valid `shutdown` for `sender`* has exactly the members `id` (UUID version 4 text), `reason`, `seq` (integer ≥ 1), `type` = `"shutdown"`, `v` = integer 3; `reason` ∈ {`exit`,`fault`,`limit`} when `sender` = client and ∈ {`disabled`,`exit`,`fault`,`limit`} when `sender` = connector. Any other `shutdown`-typed message is an ordinary message with a schema error (non-fatal, not a FIN). `RX` deliberately ignores every other schema rule. **Chunking invariance:** feeding the same bytes in any sequence of chunks MUST give the same result as feeding them whole.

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

**N-10.3 Established-phase events and their effect** (rows verified in the scratch model; letters are the scenario IDs of §8).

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
| S-4 | Bytes buffered behind a `shutdown` are judged **before** the receiver replies or terminates (R1 defect F-3). [V] SD-05, SD-06; defect D11 killed |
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

* New stable code **`E_FRAME_AUTH`** — "Frame authentication failed." — connection-fatal, never sent on the wire (audit only). Existing codes keep their meaning; `E_SEQ` additionally covers bytes after a FIN; `E_LIMIT` (fatal) additionally covers a non-`shutdown` frame at the reserved counter; `E_BAD_JSON` additionally covers `N = 0`.
* Audit events (metadata only; the allow-list of `audit.py` gains the event types and the fields `cause`, `counter`, `rx_counter`, `tx_counter`, `unanswered`, `reason`): `session_start`, `session_end{result, code?, cause?, rx_counter?, tx_counter?, unanswered?}`, `frame_auth_failure{counter}`, `abrupt_end{cause, rx_counter, tx_counter}`, `shutdown_sent{reason}`, `shutdown_received`, `schema_error{code}`, `request_discarded{cause}`, `bytes_after_end`. Never: payload, tag, key, transcript, proof.

### N-13 Testability requirements (what the Python model must expose so the matrix of §8 can be implemented)

TR-1 the counter limit `last`, the caps and the grace/timeouts are constructor parameters (never reachable from the wire, a message, or a configuration file) · TR-2 injectable clock · TR-3 injectable transport chunking and short-write behaviour · TR-4 injectable deterministic randomness · TR-5 an observable MAC-computation counter and parse-call counter (to prove C-4 and MAC-before-parse) · TR-6 audit sink hook · TR-7 the half-closed state can be held (the automatic FIN reply can be deferred) so that S-2/S-3 are testable.

---

## 4. State summary (for review; the tables of N-10.3 are normative)

```
                         verified auth_ok (client) / emitted auth_ok (connector)         [one-way latch, T-1]
HANDSHAKE ─────────────────────────────────────────────────────────────────────────────► ESTABLISHED (tx OPEN, rx OPEN)
    │                                                                                       │ local_shutdown            │ rx FIN
    │ any failure / EOF / timer                                                             ▼                           ▼
    └──────────────► FAILED ◄─── MAC | framing | JSON | E_SEQ | E_LIMIT | EOF | grace | write ── (FIN_SENT,OPEN)   (OPEN,FIN_RECEIVED)
                       ▲                                                                       │ rx FIN                │ local_shutdown
                       │                                                                       ▼                       ▼
                       └────────────────────────────────────────────── never leaves FAILED    TERMINATED  ◄──────────────┘  (both FINs, any order)
```

---

## 5. Why a (small) state machine, and what it replaces

R1's rule "`shutdown` is the end" was one sentence; the review correctly found that it left simultaneity, half-close, outstanding requests, duplicates and bytes after the end undefined. R2 defines them with fourteen rules (S-1…S-14) and **explores every ordering** of the concurrent events for four scenarios (idle, request in transit, request in flight, nothing sent) instead of arguing about a few of them: 41 + 143 + 113 + 261 = 558 distinct states, 82 terminal states, in every one both endpoints end `TERMINATED`, no request is executed after a FIN, every outcome is consistent with whether the connector executed it, no byte is left undelivered, frame counts are conserved and no failure is audited [V] (`pma2_interleavings.txt`). The reachable client outcomes are exactly `ANSWERED_OK`, `ANSWERED_ERROR:E_CANCELLED`, `ANSWERED_ERROR:E_SHUTDOWN`, `ABORTED_SESSION_ENDED` — never an unexplained state.

---

## 6. Threat-model assumptions (explicit)

### 6.1 Attacker classes

| ID | Attacker | Capability | In scope? |
|----|----------|-----------|-----------|
| M0 | **In-path party without `K`** | reads, modifies, injects, drops, reorders, duplicates, replays, delays, truncates, reflects bytes of an established connection; cannot read `K` or process memory | **yes** — this amendment |
| M1 | holder of `K` (same user, malware) | everything M0 can, plus derives session keys and forges either side | no (N-5); consequence statement K-11 |
| M2 | another user / a process that cannot open the pipe | — | blocked by DACL (AD-08), not by this amendment |
| M3 | passive reader of the stream | reads frames | out of scope: **no confidentiality** (rejected AEAD needs a new dependency) |
| M4 | denial of service (kill, stall, tamper to force failure) | ends or stalls sessions | accepted: every anomaly ends the session (fail closed) |
| M5 | content attacker (prompt injection through drawing text or LLM output) | influences the *content* of requests | out of scope: a MAC does not judge content; READ-only phase, untrusted-content marking |

### 6.2 When can M0 exist? (answer to the review's question and to finding F-6)

| ID | Scenario | M0 exists? | Evidence class |
|----|----------|------------|----------------|
| SC-1 | Pipe DACL correct (current user only), `K` file correct | **No** — anyone who can open the pipe can also read `K` | [D] AD-08, PROTOCOL §1 |
| SC-2 | Regression or misconfiguration of the pipe DACL (e.g. default descriptor, over-broad ACE) | **Yes** — a process that can open the pipe but cannot read `K` | [I] |
| SC-3 | A future non-local, relayed, proxied or logged transport (not planned) | **Yes** | [I] |
| SC-4 | A lower-privilege or sandboxed process of the same user that can reach the pipe but not the `K` file (depends on integrity-level and ACL semantics) | **Possible — unverified** | [U] (OE) |
| SC-5 | A bug in a launcher, wrapper or logging component that forwards or records bytes | **Yes** | [I] |
| SC-6 | The LLM host: it does not speak this protocol and is not on the path | No | [D] PROTOCOL (roles paragraph: "The LLM host never speaks this protocol") |

**Conclusion (stated, not hidden).** Under SC-1 — the intended configuration — M0 is empty and the amendment adds no protection beyond the DACL; its value is **defence in depth** against SC-2, SC-3, SC-5 and possibly SC-4, and a **prerequisite for the integrity claims** of the future approval protocol. Declining it (keeping `CCB-IPC/2`) is therefore a defensible owner decision (D9); the cost of accepting is the specification and test work of §12.

### 6.3 Assumptions

A-1 the OS CSPRNG is sound · A-2 HMAC-SHA-256 is a secure MAC/PRF and SHA-256 is collision-resistant · A-3 constant-time comparison primitives are used · A-4 NTFS enforces the ACL of the discovery record and the pipe DACL · A-5 M0 cannot read process memory · A-6 canonical JSON writers in all implementations agree (checked by vectors; a mismatch fails closed) · A-7 the clock is monotonic and used only for timers, never for security decisions · A-8 the transport is a reliable ordered byte stream (named pipe, byte mode); loss or reordering inside it can only be caused by M0 · A-9 a single connection exists at a time · A-10 a named pipe has no half-close (S-7) · A-11 no key reuse across protocols (K-9) · A-12 side channels other than the tag comparison are out of scope.

---

## 7. Revised test vectors (proposed; the accepted vectors TV-01…TV-05 in `AUTOCAD_CONNECTOR_PROTOCOL.md` are NOT changed by this document)

Inputs as the accepted TV-03 with `v` = 3 and `CCB3-*` labels: `K` = bytes `00..1f`; `nonce_c` = `40..5f`; `nonce_s` = `60..7f`; `session_id` = `10..1f`; `pid_client` 4242, `pid_connector` 1717; `build` `0.0.0-g1a+fake`; ids `00000000-0000-4000-8000-0000000000NN`. **Provenance:** the frame streams below are **emitted by the two executable endpoints** driven by a script (client `ping, request, ping, request, cancel, ping, request, shutdown`; connector completions and automatic answers) and equal the hand-built byte strings [V] scratch rows VR-02/VR-03; the values that already existed in R1 are unchanged and were independently produced there in Python and Node.js [V] VR-08 (fixed answers).

| Value | Hex / text |
|-------|------------|
| `T` | `897f3d15113d202e022997eb2355f844c1b3f76a18e33ec10c250eb8691530db` |
| `proof_s` / `proof_c` / `ok_proof` | `LzGt7mcOFdiOxGBbXSHvUgfFp6tM0DgMvyBFnJCY1kk` / `zTDnX-JzS_0yLh1f30hblspe-TjQOaFor2oSbh36kGM` / `IPamrEDGhnjFl9wFEyVZ0V-1GmDalWmFb4IY9xB_ZO4` |
| `session_secret` | `821a9fff4c9e11667cd76f72f139182ded129129a0ea6439ab9bcfd6f5c1fc56` |
| `K_c2s` | `2d52cedd14a9d9230e7ba0811b25690bb0df186b5c9493e2909d5d3da14524ba` |
| `K_s2c` | `b4f2f480f3eb1124bd4bc0d673be0572113887be24a639cf137b740cba6a1fa4` |

### TV-06 (revised) — a complete graceful conversation, both directions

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

### TV-07 — counter-encoding boundary (same payload: the 73-byte ping, key `K_c2s`)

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

### TV-08 — length-encoding boundary (counter 0, key `K_c2s`; payload `{}` for N = 2, otherwise `{"p":"` + `a`×(N−8) + `"}`)

| N | header | tag | frame SHA-256 |
|---|--------|-----|---------------|
| 2 | `4343423300000002` | `6acc2cd296f572013b7dfafaf6f0216e5b43d05332b3a3bae9ef44604653a471` | `abfaeedb5c4821bafdbecbd2f28b2f949054d1535244ed42507e4e17cd0ca7ad` |
| 8 | `4343423300000008` | `a786d3d8f0523a1cf3eea00a5155887072fc112acabdc3555f276c8e664ca584` | `3682ff98e9fb6b3935953cb048dee9c025cdf1452920d1010f416eeefd367914` |
| 255 | `43434233000000ff` | `de88b92449bdc12f71a5c2730fc0221b2ec5fe853db20d3319f7623909cdde2e` | `78c1611cb7d3dc4d00eefbf08e97ff2ddf2d44fc48d95cdee810aff3d3ec6d29` |
| 256 | `4343423300000100` | `9e356bdec2b0d60463288c0f6bbe5110787fb8ea528d1b009830b128211f39c3` | `c65cf2fd9479cf72c9fb3eb1c19a85dceff7ccfd4c3c9d6064e49426b717a2eb` |
| 65535 | `434342330000ffff` | `99af7c18eaae466f00e904dd9193f44bd9aefc67ff41c97b1be4c61de7d6a385` | `93dcebffab74640f0c799df55a8fbf1f96f55acbc182c790b8d15ec20d58e447` |
| 65536 | `4343423300010000` | `ce126aca5464869902059c4bf2fe8f305a64df2efbd2a8928f84309236572e6f` | `6751e662f3549b7e8bf85b96397b5adabab8c3417f27defc591789bfdf5a56e9` |

### TV-09 — receiver verdict set and attack tables

* **IP-01 receiver set:** 272 cases (`ip01/ip01_inputs.json`, 291,318 stream bytes): the two valid conversations, 223 stream attacks, 18 framing/JSON/limit cases, 7 shutdown-schema cases, 3 after-FIN cases, 4 reserved-counter cases, the empty stream and 14 truncations (2 + 223 + 18 + 7 + 3 + 4 + 1 + 14 = 272). Verdict distribution of the reference: `GRACEFUL` 7 · `E_FRAME_AUTH` 184 · `ABRUPT` 43 · `E_SEQ` 25 · `E_BAD_JSON` 7 · `E_FRAME_TOO_LARGE` 3 · `E_BAD_FRAME` 2 · `E_LIMIT` 1. Reference results SHA-256 `8a4ee44a168bf487154e9c3ec8c444012606d5fed7b711be35e81544dd91f2c5` — **the Node.js output file has the same SHA-256 byte for byte.**
* **Attack table:** 223 mutations (119 on the c2s stream, 104 on the s2c stream) — table SHA-256 `80c8978506847ad3d2cb9d29d3acb68d7f7f62ccfdb8e908d533f02cde0831af`; verdicts `E_FRAME_AUTH` 183, `ABRUPT` 19, `E_SEQ` 21; **no stream ends `GRACEFUL`, nothing out of place is ever accepted**.

---

## 8. Revised negative-test matrix (permanent tests are G1A.2; the "Scratch" column is the executed R2 reference)

A row passes only if the receiver accepts **nothing** except the genuine frames in their genuine places, ends with the stated verdict, sends nothing after a fatal error, aborts in-flight work, audits without content, and never feeds unauthenticated bytes to the JSON parser. IDs are those of `pma2_scenario_table.txt` (85 rows, all PASS [V]).

**Frame format (FM)**

| ID | Mutation / input | Expected | Scratch |
|----|------------------|----------|---------|
| FM-01 | magic `CCB2`/`CCB1` (withdrawn versions) | `E_BAD_FRAME` | ✓ |
| FM-02 | first byte wrong; `CC` then end of stream | `E_BAD_FRAME`; abrupt `eof_mid_frame` | ✓ |
| FM-04/05 | `N`=0 (header only; later bytes ignored); `N`=1 authenticated `{` | `E_BAD_JSON` | ✓ |
| FM-06/07/08 | `N` = cap valid; cap+1, `FFFFFFFF`, above hard ceiling with oversized configured cap | accepted; `E_FRAME_TOO_LARGE` from the header | ✓ |
| FM-09 | tag missing / short by 1 / one bit flipped | abrupt `eof_mid_frame` ×2; `E_FRAME_AUTH` | ✓ |
| FM-10 | authenticated payloads: duplicate key, NaN, BOM, invalid UTF-8, array | `E_BAD_JSON` | ✓ |
| FM-11 | untagged frame in tagged traffic, alone / followed by a genuine frame | abrupt; `E_FRAME_AUTH` | ✓ |
| FM-12/13 | handshake frame 4096 vs 4097 bytes; worst-case handshake sizes | accepted / `E_FRAME_TOO_LARGE`; 521 ≤ 4096 | ✓ |

**Counters (CT)**

| ID | Mutation / input | Expected | Scratch |
|----|------------------|----------|---------|
| CT-01/02 | swapped, skipped, replayed frame | `E_FRAME_AUTH` after exactly one MAC per received frame (no counter search) | ✓ |
| CT-03 | MAC failure | `rx_counter` unchanged, FAILED, nothing sent | ✓ |
| CT-04 | counters per direction; unrelated to `seq` | 8/7 sent, 7/8 received; connector shutdown `seq` 1 at counter 6 | ✓ |
| CT-05/05b/06/07 | reserved counter: sender switches to `shutdown(limit)`; authenticated non-shutdown frame at counter `last` is fatal; bytes after it fatal (limit injected, TR-1) | `E_LIMIT` / `E_SEQ` | ✓ |
| CT-08/09 | another session (same `K`, other nonces); reflection both ways | `E_FRAME_AUTH` | ✓ |

**Transition (ST)**

| ID | Mutation / input | Expected | Scratch |
|----|------------------|----------|---------|
| ST-01 | normal handshake: both latched, keys equal the vectors | ESTABLISHED | ✓ |
| ST-02/02b/03 | tag stripped after the latch; padded untagged frame; tagged frame where `auth` is expected | `E_BAD_FRAME` after 5 s / `E_FRAME_AUTH` / `E_AUTH` | ✓ |
| ST-04 | `auth` + first tagged frame in one write, **every split offset** and byte-wise | one single outcome: ESTABLISHED, frame accepted | ✓ |
| ST-05 | authenticated `hello` after the latch | `E_AUTH` | ✓ |
| ST-06 | `hello.v` = `[2]`, `[1,2]`, `[1]`, `[]` / `[3]`, `[2,3]` | `E_VERSION_UNSUPPORTED` / proceeds | ✓ |
| ST-07/08/11 | injected handshake error frame; rewritten `hello_ack`; forged `auth_ok` | FAILED, no parameter change, no retry, nothing sent, never ESTABLISHED | ✓ |
| ST-09/10 | latch one-way; no code path clears it | true | ✓ (static + 500 inputs) |

**Shutdown (SD)**

| ID | Scenario | Expected | Scratch |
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

| ID | Scenario | Expected | Scratch |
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

## 9. Evidence (design evidence only — `docs/audit/pma_r2_evidence/`; scratch, not product code, not collected by the tests)

### 9.1 Commands
`python -I pma2_run.py` (85 rows; writes the tables and `ip01/`) · `node pma2_crosscheck.js` then `python -I pma2_compare.py` · `python -I pma2_mutants.py` · `python -I ip01/ip01_compare.py <submitted.json>`. The scratch code imports nothing from the project; it writes only its own folder.

### 9.2 Results [V]

| Item | Result |
|------|--------|
| Scenario rows | **85 / 85 PASS** (vector 9, frame 13, counter 10, transition 12, shutdown 26, io 10, key 3, mutation 1, ip01 1) |
| Vectors produced by running the endpoints | c2s and s2c streams byte-identical to the hand-built vectors; both TERMINATED; counters 8/7 |
| Exhaustive interleavings | 4 scenarios · 558 states · 82 terminal · **0 violations** |
| Stream attacks | 223 / 223 rejected |
| Python ↔ Node.js/OpenSSL | handshake, keys, 15 tags, both stream digests, 8 counter tags, 6 length frames: **identical**; **272 / 272 receiver verdicts identical**; results files byte-identical |
| Two Python receivers | agree on 272 cases, whole and byte-wise |

### 9.3 Mutation sensitivity of the scenarios themselves [V]
Thirty-one defects were injected, one at a time, into a temporary copy of the model; **31 / 31 are killed**. First run (30 defects): 28 / 30 — the two survivors (tag omits the **length**, tag omits the **domain label**) revealed finding F-4; a counter-search defect was killed only by a consistency check and a forged-`auth_ok` defect only by a static check, so decoder-level and behavioural rows were added (CT-01, CT-02, ST-11) and **known-answer pins** (scratch row VR-08) became mandatory. Defect list: tag omits counter / length / label · one key for both directions · MAC not verified · receive counter never advances / advances before the check · counter search · `==` instead of constant-time compare · latch cleared by a framing error · bytes behind the FIN not judged · request executed after our FIN · in-flight request not answered when the client leaves · magic checked only at 4 bytes · length 0 accepted · cap not enforced from the header · frame timer ignores body and tag · no reserved-counter rule · version 2 selectable · EOF without FIN treated as clean · handshake cap equals frame cap · `proof_s` not verified · grace not enforced · error frame after a MAC failure · JSON parsed before the MAC · counter wraps · counter reuse after a failed write · `ok_proof` not verified · crossing request not marked aborted · half-closed state accepts frames · decoder resynchronises after a fatal error (added after the parser-state requirement was re-read).

### 9.4 What the evidence does NOT show [U]
Real I/O, real threads and lock ordering (OE-15), timing of the tag comparison (OE-2), load and 1 MiB cost (OE-12), Windows pipe/ACL/DPAPI behaviour (SC-4, K-3, K-13), a .NET implementation, an implementation by an independent author (IP-01), that the interpretations C1–C12/I-1…I-5 are what the owner wants (OE-9), and anything about AutoCAD.

| File | SHA-256 (LF) |
|------|---------------|
| `pma2_model.py` | `103648119b499784d905a855da5f3e3d5e7cac66b55483655f373e3dbec16a72` |
| `pma2_run.py` | `7650313a28da2a48cbbcd92bd117c1bf2cdd055ec707749fcb67467b1dbaaed8` |
| `pma2_mutants.py` | `6a905808a6ae638e9037272742fd52cca6b01ed6d2b9a4a9cb6f114c5f68d687` |
| `pma2_crosscheck.js` | `1040e0ce57fc6c5970b20495729a840e7309e87eda141aa92b51a66afe17f58f` |
| `ip01/ip01_inputs.json` | `3edd6cdb1aa396101eadd321e3f07880efc2b515989875d500e297608d0589f1` |
| `ip01/ip01_reference_results.json` | `8a4ee44a168bf487154e9c3ec8c444012606d5fed7b711be35e81544dd91f2c5` |
| `pma2_scenario_table.txt` | `f7136af8aa25d8f7729953726e2087f1592a87469054ad4fc546cd0dff63b143` |
| `pma2_mutation_table.txt` | `80c8978506847ad3d2cb9d29d3acb68d7f7f62ccfdb8e908d533f02cde0831af` |

---

## 10. Independent verification milestone IP-01 (requirement 8)

**Purpose.** Show that the *normative text* — not the Python model — is sufficient to reproduce the handshake values, the frames and the receiver verdicts, by an author who has not seen the model. Until IP-01 passes, "two implementations agree" means only "one author agrees with himself".

| Item | Definition |
|------|-----------|
| Independence criteria (all required) | (i) the implementer is not the author of this specification, the model or the scratch code (not Claude in this session); (ii) has **not seen** `src/claude_cad_bridge/ipc_protocol/`, `pma2_model.py`, `pma2_run.py`, `pma2_crosscheck.js` or `ip01_reference_results.json`; (iii) uses a language/runtime and standard cryptographic library of their own choosing (different from the author's Python); (iv) works from **Annex N (§3) only** (it states the canonical-JSON rule in N-1); (v) signs an independence statement; (vi) a .NET implementation at G1B (IP-02) does not replace IP-01. |
| Who | named by the owner (a human engineer, or an independent reviewer/model instance operating outside this session); **this session does not run IP-01** |
| Inputs given | Annex N text · `ip01/ip01_inputs.json` (task H: handshake objects; task F: message lists, counter and length boundary recipes; task R: 272 receiver cases with key, cap, `last`, sender, stream hex) · the result schema |
| Inputs withheld until submission | `ip01/ip01_reference_results.json` |
| Task H | compute `T`, `proof_s`, `proof_c`, `ok_proof`, `session_secret`, `K_c2s`, `K_s2c` |
| Task F | build the 8-frame c2s and 7-frame s2c streams (digests and every tag), the eight counter-boundary tags, the six length-boundary frames |
| Task R | for each of the 272 cases report accepted payload digests, verdict, cause — **and** the verdict when the stream is fed one byte at a time (must be identical) |
| Phase A (blind) | implementer works; produces a results file of the reference schema and an **ambiguity log** (every place the text forced a guess) |
| Phase B (compare) | `python ip01/ip01_compare.py submitted.json` — exits 0 only if everything is identical; dry-run with the Node output: 272/272 and all values identical [V] |
| Phase C (classify) | each difference is exactly one of: **implementer error**, **specification ambiguity/defect**, **reference defect**. The last two require an amendment of Annex N, new vectors and a re-run of IP-01 for the affected tasks. |
| Pass criteria | 100 % identical on tasks H, F, R (272 cases, whole and byte-wise); no unresolved difference; ambiguity log reviewed and every item either fixed in the text or recorded as intended; independence statement on file |
| Re-run policy | any change to Annex N that can alter a byte or a verdict requires IP-01 on the affected tasks before PF-01 |
| Sequencing | after G1A.2 (so the Python model matches the text), before PF-01 and before any G1B code |
| What IP-01 still leaves open | Windows pipe behaviour, threads, timers on real clocks, performance, the .NET canonical-writer pitfall (the default `System.Text.Json` encoder escapes `+` and is non-conformant) → G1B/G2 and IP-02 |

---

## 11. Protocol freeze gate PF-01 (requirement 10)

**Rule.** G1B (any transport code: pipe, socket, listener, .NET) MUST NOT begin until PF-01 is passed and recorded by the owner.

| ID | Criterion |
|----|-----------|
| PF-1 | G1A.2 implemented in the Python model, **separately authorised**, reviewed and accepted; all matrix rows of §8 are permanent tests; the suite is green |
| PF-2 | the mutation harness kills every defect **including** the two that only known-answer pins can kill (F-4) |
| PF-3 | IP-01 passed (§10) with the independence statement and a closed ambiguity log |
| PF-4 | the interpretations C1–C12 and I-1…I-5 are confirmed by the owner or turned into normative text (OE-9 closed) |
| PF-5 | the documents are consistent: protocol, architecture, threat model, acceptance (drift tests pass); the threat-model decision D9 and the key lifecycle D2 are recorded |
| PF-6 | an independent review of the key schedule and frame construction (N-5, N-6) by a reviewer other than the author is on file |
| PF-7 | the owner signs; tag `protocol-freeze-ccb-ipc-3` is created **only then** |

**Change control after the freeze.** Anything that changes a byte on the wire or a normative verdict requires: a new protocol version (`CCB-IPC/4`), a written amendment proposal with evidence, IP-01 re-run on the affected vectors, and owner approval. Pure clarifications that change no verdict are errata with a test. A finding made during G1B that needs a wire change **reopens** the amendment process; it is not patched in place. **Not frozen:** tool definitions and result schemas of future tools (versioned by `v`/`caps`), audit record fields beyond N-12, UI text.

---

## 12. Compatibility and implementation impact (for G1A.2, if authorised)

| Artifact | Change |
|----------|--------|
| Wire | `CCB3`, `v` = 3, labels `CCB3-*`, endpoint `ccb-v3-`, +32 bytes per tagged frame, handshake cap 4096; **no interoperability with versions 1 and 2, no negotiation, no fallback** |
| `framing.py` | magic `CCB3`; incremental prefix check; handshake cap; tagged mode with one-way latch, lazy decoder, per-direction counter, MAC before parse, `last` parameter |
| `handshake.py` | labels, `session_keys`, `ccb-v3-`/`"v":3`, key sanity filter, `SUPPORTED_VERSIONS = (3,)` |
| `errors.py` | `E_FRAME_AUTH` (fatal); `E_SEQ`/`E_LIMIT`/`E_BAD_JSON` extended as N-12 |
| `messages.py` | `v` const 3; `shutdown` allowed c2s; reasons `limit`, per-direction sets |
| `session.py`, `client.py` | tx/rx FIN state, grace timer, obligations O-1…O-4, outcomes, audit events, reserved counter, writer discipline |
| `audit.py` | allow-list gains the event types and fields of N-12 |
| Harness and tests | every hand-crafted frame must be authenticated; all vector constants; NT/PT labels; the matrix of §8; known-answer pins |
| Specification documents | PROTOCOL §1, §2, §3, §4, §5, §8, §9, §12 (TV-01, TV-03, TV-06…09), §13; architecture AD-08/AD-09; threat model one-liners; acceptance rows |
| Imports | **none new** — the seven-module allowance stays scoped to `ipc_protocol` and is not broadened |
| Server, registry, flags, Claude configuration, permissions | none |
| Cost | +32 bytes and two HMAC passes per frame; **unmeasured** (OE-12) |

---

## 13. Risks, Red Team, and acceptance criteria

### 13.1 Risk register (R-M1 … R-M13 of R1 are carried over; R-M3, R-M4, R-M6 and R-M7 change as noted)

| ID | Finding | Rating | Status |
|----|---------|--------|--------|
| R-M1 | M0 modification/injection/replay/reorder/delete/duplicate/reflect | High if M0 exists | closed by design [V]; M0 may be empty (§6.2) |
| R-M2 | holder of `K` forges frames | High | unchanged, out of scope (N-5); K-11 |
| R-M3 | no confidentiality | Low–Medium | accepted (D-no-AEAD) |
| R-M4 | tail truncation | Medium | detectable via S-12 [V] (the 19 attacks that cut the stream end `ABRUPT`); cannot be told from a crash |
| R-M6 | counter desynchronisation by an implementation | Medium | now covered by exact vectors, counter-boundary vectors, chunking and short-write rows, IP-01 |
| R-M7 | verify-after-parse ordering | High if introduced | rows IO-02 and defect D25 [V] |
| R2-01 | specification complexity: more rules ⇒ more divergence between implementations | Medium | exhaustive interleavings [V], KAT pins, IP-01 |
| R2-02 | availability: every anomaly kills the session; an in-path party can always force it | Medium (accepted) | fail-closed by design; M4 |
| R2-03 | abrupt end indistinguishable from a crash | Low–Medium | audited identically; no automatic rotation (K-7) |
| R2-04 | pipelining tolerance (T-7) is a deliberate leniency | Low | deterministic and chunk-invariant [V] ST-04; MUST NOT for clients |
| R2-05 | K storage depends on NTFS ACL/atomic-write semantics and best-effort zeroization | Medium | **[U]** until G2 (AC-34); fail closed (K-13) |
| R2-06 | counter assignment and write ordering under real threads | Medium | W-1…W-3; **[U]** OE-15 |
| R2-07 | test hooks (`last`, caps, timers) leaking into production configuration | Low–Medium | TR-1: constructor parameters only, with a range check; a test asserts they are unreachable from messages/config |
| R2-08 | outcome-unknown (`ABORTED_*`) is harmless for READ but unresolved for state-changing classes | **High before PROPOSE/COMMIT** | gate: reconciliation design required (N-11) |
| R2-09 | same-author evidence | High | IP-01 (§10) |
| R2-10 | hand-composed key schedule and framing | Medium–High | PF-6 independent review; the construction uses only HMAC with distinct labels |
| R2-11 | constant-time property not measured | Low–Medium | static check only; OE-2 |
| R2-12 | bytes after `TERMINATED` are not examined | Low | S-13 documented; cannot affect completed work |
| R2-13 | specification text and scratch model could drift | Medium | the text is normative; G1A.2 adds drift tests; IP-01 compares text vs. independent code |

### 13.2 Red Team of the R2 design itself

| Attack | Result |
|--------|--------|
| Inject, strip, flip, truncate, reorder, delete, duplicate, replay, reflect, cross-session | all rejected [V] 223 + 8 + 8 |
| Forge a `shutdown` to end a session or hide a truncation | needs the direction key; a forged FIN fails the tag |
| Delay or drop the real final `shutdown` | grace expiry → abrupt end, audited; a denial remains a denial |
| Send bytes after a FIN, a second FIN, or a frame crossing a FIN | `E_SEQ`/discard, never executed [V] SD-04…06, SD-09, SD-X |
| Race a request against a shutdown | exhaustive interleavings: never executed after a FIN, outcome consistent [V] |
| Force the receiver to allocate or parse before authentication | decided from the header; parse only after the tag [V] IO-02, IO-06; D16, D25 killed |
| Downgrade by editing `hello.v`, the version, capabilities or magic | transcript binding + single supported version; v2/v1 unselectable [V] ST-06 |
| Strip the tag (make the stream look untagged) | timeout or `E_FRAME_AUTH` [V] ST-02/02b |
| Exploit tolerance of a pipelined first frame | deterministic and requires a valid tag [V] ST-04 |
| Counter-limit games | the reserved slot cannot wrap; boundary vectors fix 32/64-bit encodings [V] |
| Learn from error differences (oracle) | nothing is sent after a fatal error; audit is local |
| Use `K` compromise to forge | not prevented (M1) — by design the commit gate is the human click, not this channel |
| Key/label confusion across uses | label register N-5; known-answer pins kill label/field omissions [V] |

### 13.3 Acceptance criteria for this amendment (to be checked at G1A.2, IP-01 and PF-01)

| ID | Criterion |
|----|-----------|
| PM-AC-01 | Annex N is merged into the protocol document without contradiction; documents consistent (drift tests) |
| PM-AC-02 | every row of §8 is a permanent test and passes; the mutation harness kills all defects, including without the scenario rows (pins required) |
| PM-AC-03 | the vectors of §7 are asserted as fixed values; IP-01 reproduces them in a language other than Python by an independent author |
| PM-AC-04 | chunked-read, short-write, parser-state, allocation and concurrent-shutdown tests exist and pass (IO-01…06, SD-X) |
| PM-AC-05 | the key lifecycle rules K-1…K-13 that are model-checkable pass; the OS-level ones are acceptance rows for G2 (AC-34) |
| PM-AC-06 | no new import, no server/registry/flag/configuration change; `E_FRAME_AUTH` is the only new code |
| PM-AC-07 | the flaky-test item FT-01 is tracked separately and does not gate this amendment |
| PM-AC-08 | PF-01 passed and recorded before G1B starts |

---

## 14. Separate item (requirement 9) — FT-01

`tests/test_security.py::test_terminating_the_server_leaves_no_orphan_processes` failed once in three full runs and passed in 11 of 11 isolated runs; the cause is unconfirmed (hypotheses only: PID reuse in the `tasklist`-based liveness check, or load). **This proposal neither investigates nor changes it**: no test or source file is touched, the item is not a criterion of PM-AC or PF-01, and it will be handled as its own change on the owner's decision.

---

## 15. Decisions requested from the owner

| ID | Decision | Recommendation |
|----|----------|----------------|
| D1 | Adopt Annex N (§3) as the proposed normative text and basis for G1A.2; version `CCB-IPC/3`, v2/v1 withdrawn with no fallback | Yes |
| D2 | Approve the key lifecycle K-1 … K-13 (sanity filter, discovery `v` 3, deletion/zeroization best effort, rotation only by a new enable, no automatic rotation on `frame_auth_failure`) | Yes |
| D3 | Approve the handshake frame cap of 4096 bytes | Yes |
| D4 | Approve the counter rules C-1 … C-9 (reserved last slot, `limit` reason, no search, consume at production) | Yes |
| D5 | Approve the shutdown state machine S-1 … S-14 (both directions, half-close, O-2 cancellation, grace 5 s, `E_SEQ` for bytes after a FIN, abrupt end audited) | Yes |
| D6 | Approve the completion levels L0 … L5 and the four request outcomes; accept that reconciliation for state-changing classes is a gate before PROPOSE/COMMIT (R2-08) | Yes |
| D7 | Make IP-01 a hard prerequisite of PF-01; **name who performs it** (outside this session) | Yes — your naming needed |
| D8 | Approve PF-01 (criteria PF-1…PF-7 and the change control) as a hard gate before G1B | Yes |
| D9 | **Threat-model decision:** confirm that M0 is in scope as defence in depth (SC-2, SC-3, SC-5, possibly SC-4), knowing that under SC-1 the amendment adds nothing beyond the DACL — or decline and keep `CCB-IPC/2` | I recommend accepting; declining is defensible |
| D10 | Authorise **G1A.2** (Python-only: specification text, model, harness, tests, vectors; no new imports; no runtime change) | Only after D1–D9, in a separate explicit authorisation |

### 15.1 Owner decision (recorded 2026-12-01): D1–D9 accepted in principle, with conditions

The owner accepts the architectural direction of R2 and the proposed freeze governance. **D10 (G1A.2) is not authorised.** Recorded conditions:

1. **IP-01 ownership.** ChatGPT acts as the independent implementation author in a fresh, isolated review context, deriving the implementation exclusively from Annex N and the explicitly permitted inputs; it must not use or inspect the Python reference implementation, the Node.js cross-check, the reference implementation's internal test logic, section 7 or any other section containing expected answers not included in the blind package. Claude prepares and seals the blind package, then runs the comparison only after the independent implementation is frozen. The final report must disclose that this is **independent implementation authorship, not independent institutional certification**. (Package: `docs/audit/pma_r2_evidence/ip01_seal/`, seal record `IP01_SEAL_RECORD.md`.)
2. D1–D6 are accepted as **architectural decisions**, not as a claim that every normative clause has been independently verified.
3. The 4096-byte handshake cap must be justified (N-2) and enforced before unbounded allocation (F-3, N-7).
4. Counter reservation (C-6) and shutdown semantics (S-1…S-14) must be explicit and unambiguous.
5. Transport completion remains distinct from application completion (N-11).
6. D9 is accepted as **defence in depth** against an in-path attacker without `K`; it **does not replace** pipe ACLs, process identity controls or key protection.
7. PF-01 remains a mandatory freeze gate before G1B.
8. The pre-existing flaky process-cleanup test remains a separate investigation (FT-01).

**Authorisation boundary until the owner completes the IP-01 handoff and explicitly authorises the next step:** no change to source, tests or runtime behaviour; no merge of any proposal branch into `main`; no G1B or G2; no Named Pipe or other transport; no .NET connector; no AutoCAD; no DWG/DXF; no MCP tool or capability-flag change.

**Stopped here.** Nothing is implemented. G1A.2, G1B, .NET, Named Pipe, AutoCAD, DWG/DXF, PROPOSE/COMMIT, G2 and any merge into `main` remain unauthorised.
