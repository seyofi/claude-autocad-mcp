# KG-1 — proposal to amend the handshake so both proofs bind the negotiated parameters (DESIGN ONLY)

**Status: ACCEPTED (owner decisions D1–D4, 2026-12-01) and IMPLEMENTED in the Python reference model by G1A.1 — see [G1A1_KG1_AMENDMENT_EVIDENCE.md](G1A1_KG1_AMENDMENT_EVIDENCE.md). The text below is the original proposal, kept unchanged; nothing is implemented outside the Python model (no .NET, pipe, socket, AutoCAD or PROPOSE/COMMIT).** Prepared 2026-12-01 on branch `proposal/kg1-handshake-transcript-binding`, created from the accepted G1A commit `fdfbca16c7695f3230676cad703830e1af716d29`. The accepted specification ([AUTOCAD_CONNECTOR_PROTOCOL.md](AUTOCAD_CONNECTOR_PROTOCOL.md)) and the G1A model ([G1A_PROTOCOL_CONFORMANCE.md](G1A_PROTOCOL_CONFORMANCE.md)) are **unchanged**; this proposal is a separate document so that the change is explicit and reviewable. No source, test, registry, capability flag, Claude configuration, permission or runtime was modified; no .NET, pipe, socket, file persistence, AutoCAD, PROPOSE/COMMIT or MCP tool was added.

## 0. Owner decisions on G1A (2026-12-01) and how they are honoured here

| # | Decision | Status in this work |
|---|----------|---------------------|
| 1 | G1A accepted as a Python-only reference model; keep the feature branch separate; do not merge | Honoured: `main` is still `2870177`; G1A branch untouched; this proposal lives on its own branch |
| 2 | Seven-module import allowance accepted only if scoped to `ipc_protocol`, all other restrictions kept, regression test proving it cannot spread, allow-list not broadened | Honoured: no code touched; the regression test (`test_protocol_import_allowance_is_narrow_and_other_rules_still_apply`, `tests/test_security.py`) re-run and green; **this amendment needs no new module** (`hashlib`, `hmac`, `struct` are already allowed) |
| 3 | C1–C12 are provisional model interpretations, not final cross-language requirements; keep the distinctions; record outstanding measurement and cross-implementation requirements | Honoured: §9.3 records them as an evidence register (OE-1 … OE-11); C1–C12 are not altered |
| 4 | KG-1 is a mandatory specification defect to resolve before G1B: bind canonical `hello`/`hello_ack`; define transcript, exclusions, role/domain separation, hash inputs; regenerate TV-03; negative tests; versioning | Proposed in §4–§8; **vectors regenerated here as proposals** (§6); negative tests specified (§7) and the principle validated by a scratch experiment; versioning in §8 |
| 5 | Design-only proposal and evidence plan; no implementation of any prohibited item | Honoured |
| 6 | No change to registry, flags, Claude configuration, permissions or runtime | Honoured (see §10) |
| 7 | Report: spec changes, transcript definition, vectors, negative matrix, compatibility, risks and Red Team | §4, §5, §6, §7, §8, §10 |

## 1. The defect (KG-1) and its measured size

The accepted proofs are `HMAC(K, "CCB1-S\0" ‖ nonce_c ‖ nonce_s ‖ session_id ‖ pid_connector ‖ pid_client)` and the mirrored `proof_c`. They authenticate the nonces, the session id and the two process ids, **but not the negotiated parameters**: `v`, `want_class`, `max_class`, `caps`, `limits.*`, `build`, `client.*`, and the message ids. A peer that can alter bytes in transit without knowing `K` (not the Mission 3 threat model, which excludes this by N-5, but a defence-in-depth gap the client can only bound, C12) can change those fields without invalidating either proof. G1A pinned this with `test_known_gap_kg1_the_proofs_do_not_bind_the_negotiated_parameters`.

**Measured with a scratch experiment** (§9.1): applying 55 single-parameter mutations (every leaf value of `hello` and `hello_ack` changed, every field removed, an unknown field added, array elements added/removed/reordered), the accepted proofs **detect 11 and miss 44**; the proposed transcript-bound proofs **detect all 55**. The 11 detected are exactly the mutations touching `nonce_c`, `nonce_s`, `session_id` and the two pids (or removing the structure that holds them); every negotiated parameter is among the 44 missed.

## 2. Goals and non-goals

**Goals.** (G-1) Any change to any field of `hello` or `hello_ack` — now or added by a future version — invalidates both proofs. (G-2) The binding is domain- and role-separated, order-unambiguous and downgrade-resistant. (G-3) The construction is independent of transport and implementable identically in Python and .NET with published vectors. (G-4) No new cryptographic primitive, no new module (SHA-256 and HMAC-SHA-256 only). (G-5) The break from v1 is explicit and un-negotiable (no silent downgrade).

**Non-goals.** Per-message authentication of post-handshake traffic (a separate amendment, recommended before any PROPOSE/COMMIT, §10 R-P1); protecting against a same-user attacker who can read `K` (N-5); anything about the pipe, AutoCAD or approvals.

## 3. Alternatives considered

| Option | Idea | For | Against | Verdict |
|--------|------|-----|---------|---------|
| **A (proposed)** | hash the canonical JSON of the validated `hello` and of `hello_ack` minus `proof_s`, length-prefixed and domain-separated; both proofs MAC that hash | binds every present and future field automatically; reuses the accepted canonical form (PROTOCOL §5); no new message; closed schemas make the encoding injective | depends on a conformant canonical writer in every language (a mismatch fails **closed**, i.e. availability, not safety) | **recommended**; mitigated by normative encoding constraints (§5.3) and cross-language vectors (§6) |
| B | hash the **exact payload bytes** of the two frames; move `proof_s` into a separate frame so it is not hashed into itself | no canonicalisation dependence at all; byte-exact | adds a message and a client state; any benign re-encoding fails (strict); implementations must retain raw bytes | fallback if cross-language canonicalisation proves fragile (OE-1) |
| C | MAC a hand-picked list of fields | small | new fields silently unbound; list drift; the very defect class KG-1 is | rejected |
| D | binary TLV transcript in fixed field order | no JSON escaping issues | second encoding to specify and test; schema changes need transcript changes | rejected (A's restricted alphabets give the same safety) |

## 4. Exact specification changes proposed (against `AUTOCAD_CONNECTOR_PROTOCOL.md`; the accepted text stays as is until the owner approves)

| ID | Section | Change |
|----|---------|--------|
| AM-1 | §3.2 | **Replace** the two proof formulas by the transcript-bound definitions of §5; remove `nonce_c`, `nonce_s`, `session_id` as separate MAC inputs (they are inside the transcript); keep the two OS-observed pids as separate inputs (defence in depth) |
| AM-2 | §3.1 / §5 | Protocol identifier **`CCB-IPC/2`**: frame magic `CCB2`; every post-handshake message carries `"v":2`; `hello.v` lists only versions the client supports (today exactly `[2]`); `hello_ack.v` = 2 |
| AM-3 | §4 | **Withdraw v1** before any deployment: implementations MUST NOT offer, accept or fall back to version 1; a connector that receives a `hello` whose list does not contain 2 answers nothing (pre-auth) and audits `E_VERSION_UNSUPPORTED`. The `v` list stays in the format so a future version can be negotiated, **and because it is part of the transcript, tampering with it is detected** |
| AM-4 | §3.2 | `proof_c` additionally covers `proof_s` (binds the client's confirmation to the exact connector proof it saw) |
| AM-5 | §3.1 | **Optional (owner decision D3, recommended):** key confirmation — `auth_ok` gains `ok_proof = HMAC(K, "CCB2-OK\0" ‖ T ‖ proof_s ‖ proof_c)`; the client enters READY only after verifying it, so an in-path peer cannot fabricate `auth_ok` for a connector that rejected the client |
| AM-6 | §5 | Normative encoding constraints for transcript objects (§5.3) |
| AM-7 | §3.3 | Failure behaviour unchanged: any proof mismatch (key or transcript) → `E_AUTH`, no response body, throttle failure recorded. No new error code |
| AM-8 | §1 | Discovery record `"v":2`; pipe leaf name prefix `ccb-v2-` (so v1/v2 endpoints can never collide) |
| AM-9 | §12/§13 | Vectors: TV-01 regenerated for `CCB2`/`"v":2`; **TV-03 regenerated** (§6); new TV-03c (key confirmation) and the 55-row mutation table digest; TV-02 and TV-04 unchanged (TV-02's `protocol` binding field is illustrative and moves to 2 when the approval protocol is specified); tests PT-11..15 amended and NT-01..NT-26 added (§7) |

## 5. Handshake transcript definition (normative text proposed for §3.2)

### 5.1 Inputs and exclusions
* `H` = `canon(hello)` — the **validated** `hello` object exactly as the client sent it: members `client{name,pid,version}`, `id`, `nonce_c`, `type`, `v`, `want_class`. **Nothing is excluded** (hello carries no proof).
* `A` = `canon(hello_ack \ {proof_s})` — the **validated** `hello_ack` object with exactly one member removed, `proof_s`: members `build`, `caps`, `id`, `limits{max_frame,max_inflight,ping_ms,read_returned,read_scanned}`, `max_class`, `nonce_s`, `pid`, `session_id`, `type`, `v`. (`proof_s` is excluded because it is computed from `A`; `proof_c` and everything in `auth`/`auth_ok` come after the transcript and are not part of it.)
* `canon` is the accepted canonical encoding (PROTOCOL §5): UTF-8, object keys sorted by code point, no insignificant whitespace, integers in decimal, arrays in their given order.

### 5.2 Construction
```
T        = SHA-256( "CCB2-TRANSCRIPT" ‖ 0x00 ‖ u32be(len(H)) ‖ H ‖ u32be(len(A)) ‖ A )
proof_s  = HMAC-SHA-256(K, "CCB2-S"  ‖ 0x00 ‖ T ‖ u32be(pid_connector) ‖ u32be(pid_client))
proof_c  = HMAC-SHA-256(K, "CCB2-C"  ‖ 0x00 ‖ T ‖ proof_s ‖ u32be(pid_client) ‖ u32be(pid_connector))
ok_proof = HMAC-SHA-256(K, "CCB2-OK" ‖ 0x00 ‖ T ‖ proof_s ‖ proof_c)                      (AM-5 only)
```
* **Domain separation:** four distinct ASCII labels, each with the protocol version (`CCB2`) and a NUL terminator; `T` has its own label, so a transcript hash can never be confused with a MAC input.
* **Role separation:** `S` and `C` labels, the pid order is swapped between the roles, and `proof_c` contains `proof_s`; a reflected `proof_s` can therefore never verify as `proof_c` (and vice versa).
* **Unambiguous concatenation:** `H` and `A` are length-prefixed with a fixed-width big-endian `u32` (frames are ≤ 4 MiB so lengths fit); every MAC input is fixed-length except `T`'s sub-parts, which are length-prefixed.
* **pids:** each side uses the pids **observed from the operating system** (connector: its own pid and the pipe client's pid; client: its own pid and the connector pid learned from the discovery record/OS). The claimed pids are also inside `H`/`A`; the connector already refuses a `hello` whose claimed pid differs from the observed one (unchanged).
* **`K`:** the 32-byte per-run key, used **only** with the four labels above.

### 5.3 Normative encoding constraints (AM-6)
(i) The endpoint canonicalises the **validated object** (not the wire bytes). (ii) Every string member of `H`/`A` is already restricted by the closed schemas to ASCII alphabets that need **no JSON escaping** (UUIDs, base64url, `[A-Za-z0-9._-]`, `[A-Za-z0-9.+-]`, enumerations); integers are in `[0, 2³¹−1]`; no floats, booleans or nulls occur. (iii) A conformant writer MUST emit those characters literally — in particular `+` — and MUST NOT HTML-escape or `\u`-escape printable ASCII (the default .NET `System.Text.Json` encoder does and is **not** conformant; the vectors contain a `+` precisely to catch it). (iv) A mismatch between two implementations makes the handshake fail closed (`E_AUTH`); it can never weaken it.

### 5.4 Verification order
* **Client:** after strict validation of `hello_ack` (existing checks C12 stay as defence in depth): compute `T` from *its own sent hello* and the received `hello_ack \ {proof_s}`; verify `proof_s` in constant time; only then send `auth` with `proof_c`. With AM-5: verify `ok_proof` in `auth_ok` before READY.
* **Connector:** compute `T` after it has built `hello_ack` from the received `hello`; verify `proof_c` in constant time; failure → silent close, `E_AUTH`, throttle failure recorded (unchanged).
* **Injectivity argument:** for the closed schemas the canonical encoding of two different objects differs; with length prefixes and a collision-resistant hash, two different `(hello, hello_ack)` pairs yield the same `T` only through a SHA-256 collision.

## 6. Proposed test vectors (regenerated; two independent canonical writers in Python and a Node.js/OpenSSL implementation agree on every value)

Inputs: `K` = bytes `0x00..0x1f`; `nonce_c` = `0x40..0x5f`; `nonce_s` = `0x60..0x7f`; `session_id` = `0x10..0x1f`; `pid_client` = 4242; `pid_connector` = 1717; message id `00000000-0000-4000-8000-000000000001`.

* **H (218 bytes):** `{"client":{"name":"claude-cad-bridge-server","pid":4242,"version":"0.1.0"},"id":"00000000-0000-4000-8000-000000000001","nonce_c":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","type":"hello","v":[2],"want_class":"READ"}`
* **A (351 bytes):** `{"build":"0.0.0-g1a+fake","caps":["cancel","cursor"],"id":"00000000-0000-4000-8000-000000000001","limits":{"max_frame":1048576,"max_inflight":1,"ping_ms":5000,"read_returned":5000,"read_scanned":50000},"max_class":"READ","nonce_s":"YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8","pid":1717,"session_id":"EBESExQVFhcYGRobHB0eHw","type":"hello_ack","v":2}`
* **T** = `ed78a2ead0d7d28cf62e021895c691645b134af1c429497202645e6a1282db3c`
* **TV-03 (v2):** `proof_s` = `BJJkynDpUyLRtGWCCT3cbSnTMHFiJnN5tShW5cPVm7Q` (hex `049264ca70e95322d1b46582093ddc6d29d3307162267379b52856e5c3d59bb4`) · `proof_c` = `TUPchqWEbQ83fazWhZ5V4kI39XgH3Kmj2BCpd9HEjAM` (hex `4d43dc86a5846d0f377dacd6859e55e24237f57807dca9a3d810a977d1c48c03`) · `proof_c ≠ proof_s`.
* **TV-03c (AM-5):** `ok_proof` = `IUxdY5KtLcPOGF7cnOLH7PXSUCJfVXOseI0XHeCAeiQ`.
* **For comparison, the accepted v1 values for the same nonces/pids:** `proof_s` `O3ZSwOQ2JXESBGdUHfS7auPLFW4HjeVAwRkTGVX1fbY`, `proof_c` `RAPPLp6jT_F0n9w4-6GWOaxCoXqB13IKTyNKQEtRQJA` — they do not verify under v2 (different labels and inputs).
* **TV-01 (v2):** canonical payload `{"id":"00000000-0000-4000-8000-000000000001","seq":1,"type":"ping","v":2}` (73 bytes); frame hex `43434232000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a327d`.
* **TV-03m — mutation table:** 55 rows (`kg1_mutation_table.txt`), each = `index|mutation|proof_s'|v2:detected|v1:detected/UNDETECTED`; SHA-256 of the file `355ec18efa5632f0d68c5887b3fe3c6b21e3edb2d97412501f9d7c2bf46d3daf`. Sample rows (T and `proof_s` differ from the originals for every mutation):

| Mutation of the exchanged parameters | T′ (prefix) | proof_s′ (prefix) | v2 | accepted v1 proofs |
|--------------------------------------|-------------|-------------------|----|--------------------|
| `hello.v` `[2]` → `[3]` | 33b43d1f0e95 | MCEI8rAJlL | detected | **missed** |
| `hello.v` + extra element | 97744c06dda7 | Se7SKaQ-UR | detected | **missed** |
| `hello.want_class` changed | cb767fafe4db | vZhe9xGASk | detected | **missed** |
| `hello_ack.max_class` changed | 46c0b04d2802 | p_IowLzceR | detected | **missed** |
| `hello_ack.limits.max_frame` changed | aa068836e724 | oKNkxi0OjL | detected | **missed** |
| `hello_ack.limits.max_frame` removed | abfde86190e2 | Jj4VrbF2Ol | detected | **missed** |
| `hello_ack.caps` reordered | 1b20f79b2efe | o75GFd8zvK | detected | **missed** |
| `hello_ack.caps` − one element | 7405309c8f44 | DXgFXmdG4f | detected | **missed** |
| `hello_ack.build` changed | 11a522e08caf | ExoigtNJCL | detected | **missed** |
| `hello_ack.v` changed | 67a1f2272061 | 5Ml6TUIkU5 | detected | **missed** |

Other checks in the experiment: swapping the roles (`proof_c` formula applied as `proof_s`) differs; swapping the pid order differs; a **benign re-encoding** of `hello` (different whitespace/key order on the wire) gives the **same** `T` (the transcript is over the validated object, §5.3(i)); the v1 proofs do not verify under the v2 labels.

## 7. Negative-test matrix (planned tests; NOT implemented — to be added by the authorised implementation step)

Every row passes only if both endpoints refuse to enter the authenticated state with `E_AUTH` (connector: silent close and throttle failure; client: raises `E_AUTH`), and no handler ever starts.

| ID | Mutation (applied in transit or by a forged endpoint) | Expected | Addresses |
|----|--------------------------------------------------------|----------|-----------|
| NT-01 | `hello.v` list changed (added, removed, replaced, reordered) | `E_AUTH` (or `E_VERSION_UNSUPPORTED` before the proof if 2 is absent) | version downgrade |
| NT-02 | `hello.want_class` changed | `E_AUTH` | class request substitution |
| NT-03 | `hello.client.{name,version,pid}` changed | `E_AUTH` (pid also `E_CLIENT_REJECTED` first) | identity substitution |
| NT-04 | `hello.id`/`hello_ack.id` changed (either) | `E_AUTH` | correlation substitution |
| NT-05 | `hello.nonce_c` / `hello_ack.nonce_s` / `session_id` replaced | `E_AUTH` | nonce / session splicing |
| NT-06 | `hello_ack.max_class` raised to PROPOSE/COMMIT (client bound C12 disabled in the test) | `E_AUTH` | ceiling upgrade |
| NT-07 | each `hello_ack.limits.*` changed or removed (5 members) | `E_AUTH` | limit relaxation/tightening |
| NT-08 | `hello_ack.caps` element added, removed, reordered, replaced | `E_AUTH` | capability substitution |
| NT-09 | `hello_ack.build` / `pid` / `v` / `type` changed | `E_AUTH` | parameter substitution |
| NT-10 | any member of `hello` or `hello_ack` removed | `E_AUTH` or `E_SCHEMA` (strict schema first) — never accepted | field stripping |
| NT-11 | an **unknown** member added to `hello`/`hello_ack` | `E_SCHEMA` (closed schema) — and, if a future version allows it, `E_AUTH` | extension smuggling |
| NT-12 | **exhaustive**: all 55 generated mutations (§6 TV-03m), each ⇒ `T′ ≠ T`, `proof_s′ ≠ proof_s`, `proof_c′ ≠ proof_c`, `ok_proof′ ≠ ok_proof` | all 55 detected; table digest equals §6 | completeness (G-1) |
| NT-13 | reflect `proof_s` as `proof_c`; compute `proof_c` without `proof_s`; use the `S` label for `C` | `E_AUTH` | role/domain confusion |
| NT-14 | swap the pid order in either proof | `E_AUTH` | role confusion |
| NT-15 | present **v1 proofs** (accepted construction) to a v2 endpoint | `E_AUTH` | cross-version replay |
| NT-16 | client offers `[1]` / `[1,2]` / `[]`; connector receives magic `CCB1` | refused (`E_VERSION_UNSUPPORTED` / `E_BAD_FRAME`), nothing negotiated | downgrade to the withdrawn version |
| NT-17 | in-path rewrite of `hello_ack` after the connector computed `T` (client side) | client `E_AUTH`, never sends `auth` | transit tampering |
| NT-18 | in-path rewrite of `hello` before the connector (connector side) | connector `E_AUTH` on `proof_c` | transit tampering |
| NT-19 | replay a recorded complete v2 handshake | `E_AUTH` (fresh nonces change `T`) | replay |
| NT-20 | forged `auth_ok` without `ok_proof`, with a wrong `ok_proof`, or `ok_proof` from another session (AM-5) | client refuses READY | forged confirmation |
| NT-21 | benign re-encoding of `hello` (whitespace, key order) | **accepted**, same `T` | confirms §5.3(i) |
| NT-22 | non-conformant writer (escaped `+` or non-ASCII) on either side | `E_AUTH` (fail closed) | cross-language canonicalisation drift |
| NT-23 | `auth.session_id` ≠ `hello_ack.session_id` | `E_AUTH` | session splicing |
| NT-24 | proofs of 31/33 bytes, wrong alphabet, non-canonical base64url | `E_SCHEMA` / `E_AUTH` | malformed proof |
| NT-25 | constant-time comparison used (static check) and timing measured per implementation | recorded under OE-2 | timing oracle |
| NT-26 | mutation-sensitivity run: delete each of {`T` omits hello, `T` omits an ack member, `proof_s` omits `T`, `proof_c` omits `proof_s`, labels equal, pid order equal} from the code | every defect killed by at least one test | tests able to fail |

## 8. Compatibility and versioning implications

| Artifact | Impact |
|----------|--------|
| Wire format | **Backward-incompatible by design.** Magic `CCB1`→`CCB2`, `v` 1→2, new proof inputs and labels. A v1 and a v2 peer fail at the first four bytes (pre-auth silent close / `E_BAD_FRAME`); there is no negotiation between 1 and 2 and **no fallback** (that would reopen the downgrade) |
| Deployments | **None exist.** v1 was only specified and modelled; no connector, plug-in or released server speaks it. Withdrawing it costs nothing now and is impossible to do cleanly later |
| Future versions | The `v` list remains a list; because `hello` is inside `T`, a future version can be negotiated without a downgrade window. Any new member of `hello`/`hello_ack` is bound automatically (but the closed schemas reject it until specified) |
| Discovery / endpoint names | `connection.json` `"v":2`; endpoint leaf `ccb-v2-<16 hex>` (AM-8) |
| Specification text | PROTOCOL §1, §3.1, §3.2, §4, §5, §12 (TV-01, TV-03), §13 (PT-11..15) change on approval; TV-02 and TV-04 do not (TV-02's illustrative `protocol` field is revisited with the approval protocol) |
| G1A model and tests (when implementation is authorised) | `framing.py` (magic), `messages.py` (`v` constants, `auth_ok`+`ok_proof` if AM-5), `handshake.py` (labels, `transcript_hash`, proofs), `session.py` and `client.py` (retain the validated `hello`, hash `hello_ack` minus `proof_s`), `tests/protocol_support.py`, the PT-01/11–15/18/32 tests and TV constants, `tests/test_docs_consistency.py` vector checks (TV-01/TV-03), the traceability test. **No new import is needed**, so the seven-module allowance is not broadened |
| Existing runtime | none: the MCP server, registry, flags and Claude configuration are not affected |

## 9. Evidence plan

### 9.1 Done now (design evidence only; archived in `docs/audit/kg1_amendment_evidence/`)
Scratch reference computation in Python with **two independent canonical writers** (agree), an independent **Node.js/OpenSSL** implementation (agrees on H/A lengths, `T`, `proof_s`, `proof_c`, `ok_proof`), and the **55-mutation experiment** (v2: 55/55 detected; accepted v1 proofs: 11/55). These are scratch scripts, not project code, not collected by the test suite, and they touch nothing outside their folder.

### 9.2 Proposed phases (each needs your explicit authorisation)
| Phase | Content | Exit criteria |
|-------|---------|---------------|
| E1 | owner review of this proposal; decisions D1–D6 | decisions recorded |
| E2 (**G1A.1**, Python only) | amend the specification text; update the model and tests; implement NT-01…NT-26; regenerate TV-01/TV-03; add the mutation-sensitivity run (NT-26) | all NT pass; 55-row digest equals §6; mutation score reported; full suite green; import allowance unchanged; flags/registry/server untouched |
| E3 (before G1B code) | cross-implementation agreement on the shared vector file in at least two languages (Python + .NET); parser-differential corpus exchange | all vectors and the 55 rows identical in both; any divergence resolved by fixing the writer, not the vectors |
| E4 | measurement items OE-2…OE-5 | numbers recorded |
| E5 (G1B/G2 only) | Windows-specific items OE-6…OE-8 | outside this proposal |

### 9.3 Outstanding measurement and cross-implementation register (G1A's provisional interpretations stay provisional until these close)
| ID | Requirement | Needed before |
|----|-------------|---------------|
| OE-1 | Canonical JSON + HMAC + SHA-256 vectors identical in ≥ 2 independent implementations, including a `+` in `build` and non-default encoder settings (Python and Node agree today for the proposed vectors; .NET pending) | any .NET code |
| OE-2 | Timing measurement of the proof comparison per implementation (constant-time is currently INFERRED; mutant M14 survived) | G1B |
| OE-3 | CPU/memory under load for the frame decoder and depth scan at 1 MiB frames and flood rates | G1B |
| OE-4 | Real I/O: partial reads/writes, buffering, blocking and cancellation | G1B |
| OE-5 | Real clocks: timeout accuracy on real transports | G1B |
| OE-6 | Windows pipe properties (DACL, `CurrentUserOnly`, first instance, reject-remote, squatting) | G1B/G2 |
| OE-7 | Audit persistence, file ACLs, append-only handles | G1B/G2 |
| OE-8 | Thread, lock and `Application.Idle` behaviour inside AutoCAD 2026.1.1 | G2 |
| OE-9 | Confirmation of C1–C12 (notably C2 sequence semantics, C6 order of checks, C7 decode order) as cross-language requirements, or their amendment | before the spec is declared final |
| OE-10 | Randomness source and key-file lifecycle on the target system | G1B |
| OE-11 | Differential fuzzing between implementations (same corpus, same verdicts) | G1B |

## 10. Remaining risks and Red Team findings

| ID | Finding | Rating | Status after the amendment |
|----|---------|--------|----------------------------|
| R-A1 | Parameter substitution (KG-1) | High / Low (needs an in-path peer) | **Closed by design** for every present and future handshake member (55/55 in the experiment); unproven until implemented and cross-checked |
| R-A2 | Version downgrade to the withdrawn v1 | High | Closed **only if v1 is withdrawn everywhere** (AM-3); an implementation that accepts both reopens it — NT-16 |
| R-A3 | Canonicalisation divergence between languages | Medium (availability) | Fails closed; mitigated by §5.3, vectors, OE-1; fallback option B |
| R-A4 | Chosen-input MAC oracle: the connector reveals `proof_s` to any peer that can send a `hello` | Low | HMAC is a PRF; the label separates `proof_s` from every other MAC; `T` contains the client's fresh `nonce_c`, so a value cannot be replayed; no other use of `K` shares the label |
| R-A5 | Reflection / role confusion | Medium | Closed by labels, pid order and `proof_s` inside `proof_c` (NT-13/14) |
| R-A6 | Forged `auth_ok` by an in-path peer | Medium | Closed only with AM-5 (decision D3) |
| R-A7 | **No per-message authentication after the handshake** (responses can be forged by an in-path peer that relays) | High if in-path attackers are in scope (they are not, N-5) | **Open — separate amendment**; recommended before any PROPOSE/COMMIT: derive a session key from `T`, `proof_s`, `proof_c` with a new label and MAC every frame with a counter |
| R-A8 | `K` disclosure (same-user attacker, N-5) | High | Unchanged and out of scope; the amendment gives no protection against a holder of `K` |
| R-A9 | Handshake-flood CPU/DoS before authentication (hello processing) | Low–Medium | Unchanged: single connection, 5 s handshake timeout, silent close |
| R-A10 | Implementation error: hashing the wrong object (e.g. wire bytes, `hello_ack` including `proof_s`, or the sent instead of the validated object) | Medium | Caught by NT-12/NT-17/NT-18/NT-26 and cross-language vectors |
| R-A11 | Transcript length/size: `u32` prefixes assume frames ≤ 4 MiB | Low | Holds by the hard frame ceiling |
| R-A12 | Timing side channel in comparison | Low–Medium | INFERRED only; OE-2 |
| R-A13 | Out-of-order or partial handshake states (hello twice, auth before ack) | Low | Already refused by the state machine (G1A tests); re-tested in E2 |

**Verdict (my assessment).** Option A with versioning to `CCB-IPC/2` closes KG-1 completely in the model, costs no new primitive or import, and is validated by an exhaustive scratch experiment and a two-language agreement on the proposed vectors. It does **not** address R-A7, which should be decided before any write path is designed in code.

## 11. Decisions requested from the owner

| ID | Decision | Recommendation |
|----|----------|----------------|
| D1 | Transcript construction: option A (canonical JSON, §5) or option B (exact bytes + split proof frame) | **A** |
| D2 | Adopt `CCB-IPC/2` (magic `CCB2`, `"v":2`, endpoint prefix `ccb-v2-`) and withdraw v1 with no fallback | **Yes** |
| D3 | Include AM-5 key confirmation (`auth_ok.ok_proof`) now | **Yes** (small, closes R-A6) |
| D4 | Treat per-message authentication (R-A7) as a separate, mandatory amendment before any PROPOSE/COMMIT design | **Yes** |
| D5 | Authorise **G1A.1**: Python-only update of the specification text, model, tests and vectors per E2, with no new imports and no change to the runtime | After you accept D1–D4 |
| D6 | Keep the scratch evidence scripts archived under `docs/audit/kg1_amendment_evidence/` | **Yes** |

**Stopped here.** Nothing will be implemented until you decide.
