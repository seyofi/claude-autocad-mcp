# Per-message authentication amendment (RT-A9 / owner decision D4) — proposal, DESIGN ONLY

**SUPERSEDED by [revision 2 (R2)](G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md) after the owner's engineering review decision "ACCEPT WITH CHANGES — DESIGN REVISION REQUIRED"; kept unchanged below for history (its vectors c2s·0/1 and s2c·0/1 are reproduced unchanged by R2).** **Status of this revision: PROPOSED — awaiting owner review. Nothing in this document is implemented.** Prepared 2026-12-01 on branch `proposal/per-message-authentication`, created from the G1A.1 commit `35c35ab2f6b9b7aa3647c3adc1bf232cc804f3f0`. The accepted specification ([AUTOCAD_CONNECTOR_PROTOCOL.md](AUTOCAD_CONNECTOR_PROTOCOL.md), `CCB-IPC/2`), the Python model and its tests are **unchanged**. No source, test, registry, capability flag, Claude configuration, permission or runtime was modified; no .NET, pipe, socket, file persistence, AutoCAD, PROPOSE/COMMIT or MCP tool was added; **no new import or dependency is needed** by this design (`hmac`, `hashlib` and `struct` only). Context: [G1A.1 evidence](G1A1_KG1_AMENDMENT_EVIDENCE.md) (RT-A9 "OPEN"), [KG-1 proposal](G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md) (R-A7, decision D4: *"treat per-message authentication as a separate, mandatory amendment before any PROPOSE/COMMIT design"*).

## 1. The defect and its measured size

After the handshake, `CCB-IPC/2` frames are **not authenticated**: the handshake proves who the two ends are at the start, but nothing ties later bytes to that proof. A party that can alter, inject, drop, reorder, replay or reflect bytes **on an established connection without holding the key `K`** (the in-path attacker; **not** a holder of `K` — that is N-5 and stays out of scope) can therefore forge requests and responses that pass the receiver's checks. The existing `seq`, replay-set and id-echo rules (C2) catch some of it by accident, not by authentication.

**Measured** (scratch experiment, §8): 57 single-field mutations of the exchanged `request`/`response`/`ping`/`pong`/`cancel` messages; a version-2 receiver (the real library, read-only) accepts **21 as schema-valid**, and **10 of those are not stopped by the sequence rules** — they alter `deadline_ms`, `args.*`, `doc`, `result.documents[].doc` and an error `message`, i.e. exactly the content a human or an agent later relies on. The proposed version-3 receiver accepts **0**, together with **110/110** stream-level attacks (flip, strip, truncate, duplicate, drop, swap, replay, forge) and **8/8** reflections and **8/8** cross-session replays.

**Why it must precede PROPOSE/COMMIT.** The approval protocol's integrity rests on the connector executing exactly what the client sent and the client reading exactly what the connector returned (summaries, `payload_hash`, `proposal_id`, results). Channel integrity does not replace the human approval or the payload-hash binding (those stay as designed), but without it every one of them could be undermined by an in-path peer.

## 2. Goals and non-goals

**Goals.** (G-1) Every frame after the handshake is authenticated, in order and in direction: modification, injection, replay, reordering, deletion, duplication and reflection are all detected. (G-2) The JSON parser sees **only authenticated bytes** after the handshake (MAC before parse). (G-3) No dependence on canonicalisation: the MAC covers the exact wire bytes. (G-4) No new primitive, import or dependency. (G-5) The break from version 2 is explicit and has no fallback (D2 pattern).

**Non-goals.** Confidentiality (no encryption; see §3 and R-M3); protection against a holder of `K` (N-5); freshness beyond ordering (a delayed but in-order frame is still accepted — R-M5); anything about the pipe, AutoCAD, approvals or drawings.

## 3. Alternatives considered

| Option | Idea | For | Against | Verdict |
|--------|------|-----|---------|---------|
| **A (proposed)** | 32-byte HMAC tag appended to every post-handshake frame; per-direction keys from a session secret; implicit per-direction counters; MAC over the exact payload bytes; verify before parsing | simplest; no canonicalisation; parser protected; reorder/replay/drop detected by counter desync; stdlib only | +32 bytes/frame; counter desync on an implementation bug is fatal (availability) | **recommended** |
| B | MAC inside the JSON message (`mac` member over the canonical rest) | no frame-format change | needs canonicalisation on both sides (the very thing KG-1 showed to be fragile across languages); parse happens before verification; the MAC field must be excluded from itself | rejected |
| C | explicit counter field in the frame header | earlier, more precise desync diagnostics | extra attacker-visible, attacker-writable field; must itself be authenticated | rejected (implicit counters are strictly stronger and smaller) |
| D | AEAD (encrypt-then-MAC or AES-GCM/ChaCha20-Poly1305) | adds confidentiality | **no AEAD in the allowed standard library**; would need a new third-party dependency (prohibited without approval); confidentiality against a same-user process is not a goal (the OS pipe ACL is the control) | rejected |
| E | signal "MAC mode" via a negotiated capability | keeps version 2 | an attacker strips the capability → **downgrade surface**; contradicts D2 | rejected |
| F | amend version 2 in place (nothing is deployed) | no version churn | violates the owner rule that backward-incompatible changes are versioned explicitly | rejected |

## 4. Specification changes proposed (against `AUTOCAD_CONNECTOR_PROTOCOL.md`; text unchanged until approved)

| ID | Section | Change |
|----|---------|--------|
| AM-PM-1 | §1, §2, §3, §4, §5, §12 | **Protocol `CCB-IPC/3`**: frame magic `CCB3`; every handshake label becomes `CCB3-*`; `"v":[3]` / `"v":3` everywhere; endpoint leaf `ccb-v3-<16 hex>`; discovery `"v":3`. **Version 2 is withdrawn before any deployment: implementations MUST NOT offer, accept or fall back to it.** |
| AM-PM-2 | new §3.4 | **Session keys** derived once, after `proof_c`: `session_secret = HMAC(K, "CCB3-SESSION" ‖ 0x00 ‖ T ‖ proof_s ‖ proof_c)`; `K_c2s = HMAC(session_secret, "CCB3-KEY-C2S" ‖ 0x00 ‖ 0x01)`; `K_s2c = HMAC(session_secret, "CCB3-KEY-S2C" ‖ 0x00 ‖ 0x01)`. `T`, `proof_s`, `proof_c` are the transcript-bound values of §3.2, so the keys depend on **every negotiated parameter, both nonces, the session id and the pids**. `K` is used with the four handshake labels plus `CCB3-SESSION` only. |
| AM-PM-3 | §2 | **Frame authentication.** After `auth_ok` every frame is `magic ‖ u32be(len) ‖ payload ‖ tag` with `tag = HMAC-SHA-256(K_dir, "CCB3-FRAME" ‖ 0x00 ‖ u64be(counter) ‖ u32be(len) ‖ payload)`. `K_dir` is `K_c2s` for client→connector frames and `K_s2c` for connector→client frames. `counter` is **implicit** (not transmitted): a per-direction 64-bit count of frames sent/received since `auth_ok`, starting at 0 for the first frame after `auth_ok` and counting **every** frame (ping, pong, cancel, response, shutdown included). `len` is the payload length. The receiver computes the tag over the **exact bytes received** and compares in constant time **before** any JSON parsing. |
| AM-PM-4 | §2 | **State switch.** The handshake frames (`hello`, `hello_ack`, `auth`, `auth_ok`) carry **no tag** (they are authenticated by the transcript proofs and `ok_proof`). The decoder switches to tagged mode between two frames, **determined only by local state** (connector: after it has sent `auth_ok`; client: after it has verified `auth_ok`), never by a received field. An untagged frame after the switch, or a tagged frame before it, simply fails (extra/missing 32 bytes ⇒ MAC mismatch or bad magic). |
| AM-PM-5 | §9, §3.3 | **Failure behaviour.** Counter mismatch, bad tag, truncated tag, altered length → **fatal**; no response body (no oracle); the connection is closed and in-flight work aborted as for any fatal error; audit record `frame_auth_failure` with the direction and counter (never content). **New stable error code `E_FRAME_AUTH` ("Frame authentication failed.")**, fatal. |
| AM-PM-6 | §5, §8 | **Authenticated end.** `shutdown` becomes valid in **both** directions as the only graceful end of an authenticated session. EOF/broken pipe **without** a prior authenticated `shutdown` is an **abrupt end**: audited as such (`abrupt_end`), in-flight work aborted exactly as today. This is the only available detection of tail truncation (a MAC cannot prove that nothing more was coming). |
| AM-PM-7 | §2, §6 | **Limits.** The size cap and decision-before-buffering apply to `len` as today (the 32-byte tag is not counted in the cap); the 5 s frame timeout covers header + payload + tag; **no rekeying**: a direction's counter must not reach 2³² frames — the sender closes the session with `E_LIMIT` first (a new session derives fresh keys). |
| AM-PM-8 | §8 | **Relation to existing rules.** `seq`, the replay-id set, id/seq echo and the class/ceiling checks are **kept unchanged** as application-level pairing and defence in depth; they are no longer the only barrier. Order of checks per received frame: header → size cap → read payload+tag → **MAC** → JSON decode → schema → `seq` → replay-id → rest. |
| AM-PM-9 | §12, §13 | Vectors: TV-01 (`CCB3`, `"v":3`) and TV-03 regenerated; **new TV-06** (session keys and four authenticated frames, §6) and **TV-06m** (110-row mutation table digest); tests MT-01 … MT-26 (§7). |

**Unchanged:** the handshake messages and transcript construction (only labels and version number change), the class ceiling, the reserved approval types, the audit chain, every limit other than the above.

## 5. Construction summary (normative text proposed for §3.4 / §2)

```
T, proof_s, proof_c, ok_proof          as in §3.2 with labels CCB3-*
session_secret = HMAC-SHA-256(K, "CCB3-SESSION" ‖ 00 ‖ T ‖ proof_s ‖ proof_c)
K_c2s          = HMAC-SHA-256(session_secret, "CCB3-KEY-C2S" ‖ 00 ‖ 01)
K_s2c          = HMAC-SHA-256(session_secret, "CCB3-KEY-S2C" ‖ 00 ‖ 01)
frame_i        = "CCB3" ‖ u32be(len) ‖ payload ‖ HMAC-SHA-256(K_dir, "CCB3-FRAME" ‖ 00 ‖ u64be(i) ‖ u32be(len) ‖ payload)
```
* **Direction separation:** two independent keys; a frame replayed to the other direction fails. **Session separation:** fresh nonces change `T` and therefore the keys; a frame from another session fails. **Domain separation:** every use of a key has its own label; frame MACs cannot be confused with proofs or key derivation.
* **Order and completeness:** the counter is inside the MAC, so deleting, inserting, duplicating, swapping or replaying a frame makes every later frame fail; no explicit counter is transmitted.
* **MAC before parse:** after the handshake the JSON parser, the schema validators and the application never see bytes that have not authenticated.

## 6. Proposed test vectors (reproduced by two independent implementations: Python and Node.js/OpenSSL)

Inputs: as TV-03 (`K` = bytes `0x00..0x1f`, `nonce_c` `0x40..0x5f`, `nonce_s` `0x60..0x7f`, `session_id` `0x10..0x1f`, pids 4242/1717, `build` `0.0.0-g1a+fake`) but with `"v":[3]` / `"v":3` and the `CCB3-*` labels.

* `T = 897f3d15113d202e022997eb2355f844c1b3f76a18e33ec10c250eb8691530db`
* `proof_s = LzGt7mcOFdiOxGBbXSHvUgfFp6tM0DgMvyBFnJCY1kk` · `proof_c = zTDnX-JzS_0yLh1f30hblspe-TjQOaFor2oSbh36kGM` · `ok_proof = IPamrEDGhnjFl9wFEyVZ0V-1GmDalWmFb4IY9xB_ZO4`
* `session_secret = 821a9fff4c9e11667cd76f72f139182ded129129a0ea6439ab9bcfd6f5c1fc56`
* `K_c2s = 2d52cedd14a9d9230e7ba0811b25690bb0df186b5c9493e2909d5d3da14524ba` · `K_s2c = b4f2f480f3eb1124bd4bc0d673be0572113887be24a639cf137b740cba6a1fa4`
* **TV-06 frames** (payloads canonical JSON; id `00000000-0000-4000-8000-0000000000NN`):

| Direction · counter | Payload | Len | Tag (HMAC-SHA-256) |
|---------------------|---------|-----|--------------------|
| c2s · 0 | `{"id":"00000000-0000-4000-8000-000000000001","seq":1,"type":"ping","v":3}` | 73 | `70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182` |
| s2c · 0 | `{"id":"00000000-0000-4000-8000-000000000001","seq":1,"type":"pong","v":3}` | 73 | `2d287b27e290a459516275b47da09c386ae614d2727438325f99a714f98ba86e` |
| c2s · 1 | `{"args":{},"class":"READ","deadline_ms":10000,"id":"00000000-0000-4000-8000-000000000002","seq":2,"tool":"cad_list_documents","type":"request","v":3}` | 149 | `9d08ba6412d980aee8d506f27d39c5bb6a16b83fecbfb59b0d8dd84295508799` |
| s2c · 1 | `{"audit_head":"000…0 (64 zeros)","id":"00000000-0000-4000-8000-000000000002","ok":true,"result":{"documents":[{"doc":"d-0001","saved":true}]},"seq":2,"truncated":false,"type":"response","v":3}` | 240 | `696980d4d54a1ad7c4e2f776d39b3c618857e90e75a93f30ab568e65d0f8f360` |

  Full wire bytes of the first two frames: c2s·0 `43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a2270696e67222c2276223a337d70e57fe1f5be45cb46702b5585849555fcbe5b93e13a1ccf88de5592a091b182` · s2c·0 `43434233000000497b226964223a2230303030303030302d303030302d343030302d383030302d303030303030303030303031222c22736571223a312c2274797065223a22706f6e67222c2276223a337d2d287b27e290a459516275b47da09c386ae614d2727438325f99a714f98ba86e`.
* **Streams:** an 8-frame client→connector stream (ping, request, ping, request with arguments, cancel, ping, request, authenticated `shutdown`) has SHA-256 `3be2c71898698887321d6c5b33e8d429fbbabb8f3fc9e133444f0aea8a8ae57e`; the 4-frame connector→client stream `01b9434b5bc7506cc0d8b9bbb908c86ffdccd29f2e0ebbb5b2b6be54d10b5133`.
* **TV-06m:** the 110-row mutation table (`pma_mutation_table.txt`) has SHA-256 `bb93f786c7738068bcc444c3c7cc244edd755392510ef33e45a82cdf328e432e`.

## 7. Negative-test matrix (planned; NOT implemented)

Every row passes only if the receiver accepts **nothing** at or after the altered position except the genuine frame in its genuine place, closes with `E_FRAME_AUTH` (no response body), aborts in-flight work, writes an audit record without content, and never reaches the JSON parser with the unauthenticated bytes.

| ID | Mutation / confusion | Expected |
|----|-----------------------|----------|
| MT-01 | flip one bit in the payload (first, middle, last byte) of any frame | `E_FRAME_AUTH` |
| MT-02 | flip a bit in the tag (first / last byte); zero the tag | `E_FRAME_AUTH` |
| MT-03 | strip the tag; truncate it by one byte; extend the payload without recomputing | `E_FRAME_AUTH` / `E_BAD_FRAME` (frame timeout) |
| MT-04 | alter the length field (±1, ±large) | `E_FRAME_AUTH` / `E_FRAME_TOO_LARGE` (cap decided from the header first) |
| MT-05 | replay a previous frame (same direction), immediately or at the end | `E_FRAME_AUTH` |
| MT-06 | swap two frames | `E_FRAME_AUTH` |
| MT-07 | delete a frame (not the last) | `E_FRAME_AUTH` at the next frame |
| MT-08 | duplicate a frame | `E_FRAME_AUTH` |
| MT-09 | reflect a frame to the other direction | `E_FRAME_AUTH` (distinct keys) |
| MT-10 | inject a forged frame with a random tag | `E_FRAME_AUTH` |
| MT-11 | replay a frame from another session of the same `K` | `E_FRAME_AUTH` (fresh nonces ⇒ different keys) |
| MT-12 | domain-separation defects: tag computed without counter / length / label / with the other direction's key / session secret instead of direction key | rejected (mutation-sensitivity) |
| MT-13 | untagged frame after `auth_ok` (tag stripping by an in-path peer) | `E_FRAME_AUTH` |
| MT-14 | tagged frame before `auth_ok` | refused (`E_BAD_FRAME` / `E_AUTH`) |
| MT-15 | constant-time tag comparison (static check; timing measured later) | pass / OE-2 |
| MT-16 | counter limit 2³²−1 | sender closes with `E_LIMIT` |
| MT-17 | **MAC before parse**: instrument the decoder — an unauthenticated frame never reaches `decode_message`; an **authenticated** malformed JSON (buggy peer) still yields `E_BAD_JSON` | spy-based |
| MT-18 | after a MAC failure: no response bytes, in-flight task aborted, audit record without content | pass |
| MT-19 | authenticated `shutdown` in both directions ends gracefully; EOF without it is audited `abrupt_end` | pass |
| MT-20 | an authenticated peer repeating an id / wrong `seq` still gets `E_REPLAY` / `E_SEQ` (defence in depth kept) | pass |
| MT-21 | size decision from the header before buffering still holds with the tag; the cap excludes the tag | pass |
| MT-22 | frame timeout covers the tag (header+payload+tag within 5 s) | `E_BAD_FRAME` |
| MT-23 | key separation: `K`, `session_secret`, `K_c2s`, `K_s2c` all distinct; keys differ per session | pass |
| MT-24 | cross-version: a `CCB2` peer against a `CCB3` peer fails at the first four bytes; no negotiation | `E_BAD_FRAME` |
| MT-25 | decoder switch happens between frames even when `auth_ok` and the first tagged frame arrive in one read | pass |
| MT-26 | mutation-sensitivity run (tag omits counter, length, label, direction key; verify-after-parse; counter not incremented on ping; switch driven by a received field; compare with `==`) — each defect killed by at least one test | all killed |

## 8. Evidence gathered now (design evidence only; `docs/audit/pma_amendment_evidence/`)

| Experiment | Result |
|------------|--------|
| Python reference vs independent Node.js/OpenSSL implementation: transcript, proofs, session secret, both direction keys, four vector frames, both stream digests | **identical** |
| 110 stream-level attacks on an 8-frame stream (24 payload flips, 16 tag-bit flips, 8 zeroed tags, 8 stripped tags, 8 truncated tags, 8 length changes, 8 duplications, 7 swaps, 7 deletions, 8 end-of-stream replays, 8 forged frames) | **110 / 110 rejected**, nothing accepted out of place |
| reflection (each client frame fed to the connector→client receiver) | 8 / 8 rejected |
| cross-session (same frames, keys of another transcript) | 8 / 8 rejected |
| tail truncation (7 cut points) | **7 / 7 silent without the authenticated-end rule; 7 / 7 detected with AM-PM-6** — a MAC alone cannot see a cut tail |
| version-2 receiver (the real library, read-only) vs version-3 receiver on 57 single-field message mutations | v2 accepts **21** as schema-valid, **10** not stopped by the sequence rules (`request.args.count`, `.args.limit`, `.args.types[0..1]`, `.deadline_ms`, `.doc`, `response.result.documents[0].doc`, `response.error.message`); v3 accepts **0** |

These are scratch scripts (not product code, not collected by the tests); they import the protocol library read-only and write only their own folder.

## 9. Compatibility and versioning implications

| Artifact | Impact |
|----------|--------|
| Wire format | **Backward-incompatible by design:** magic `CCB3`, labels `CCB3-*`, `v`=3, endpoint `ccb-v3-`, +32 bytes per post-handshake frame. A version-2 peer and a version-3 peer fail at the first four bytes; no negotiation, no fallback |
| Deployments | **None exist** (v2 is a specification and a Python model); withdrawing it now costs nothing |
| Specification text | PROTOCOL §1, §2, §3.2 (labels), new §3.4, §4, §5, §9 (`E_FRAME_AUTH`), §12 (TV-01, TV-03, TV-06, TV-06m), §13 (PT-02 magic, PT-15) and a new §13.2 (MT matrix); TV-02/TV-04 unchanged |
| Model and tests (when authorised, G1A.2) | `framing.py` (tagged mode, counters, state switch), `handshake.py` (labels, session keys), `errors.py` (`E_FRAME_AUTH`), `session.py` and `client.py` (key derivation, switch, authenticated `shutdown`/abrupt end, audit), the harness (it must now authenticate its hand-crafted frames), all vector constants, the NT tests' labels. **No new import** — the seven-module allowance is not broadened |
| Existing runtime | none: the MCP server, registry, flags and Claude configuration are not affected |
| Size/CPU | +32 bytes and two HMAC computations per frame (a 1 MiB frame adds one pass over 1 MiB); **not measured under load** (OE-12) |

## 10. Evidence plan

| Phase | Content | Exit criteria |
|-------|---------|---------------|
| E1 | owner review; decisions D1–D6 | recorded |
| E2 (**G1A.2**, Python only) | amend the specification; update the model, harness and vectors; implement MT-01…MT-26; extend the traceability guard; run the mutation harness | all MT pass; the 110-row digest and TV-06 equal §6; MAC-before-parse proven by spy; mutants killed (with and without the exact-vector tests); full suite green; flags, registry, server and imports unchanged |
| E3 (before G1B code) | cross-implementation agreement in ≥ 2 languages including .NET (Python and Node already agree); parser/decoder differential tests on tagged streams | identical vectors, identical verdicts |
| E4 | measurement items OE-2, OE-3, OE-12 | numbers recorded |
| E5 (G1B/G2) | Windows-specific items | outside this proposal |

**Outstanding register (carried over, plus new):** OE-1 cross-language vectors (.NET pending) · OE-2 timing of constant-time comparisons · OE-3 load · OE-4 real I/O · OE-5 real clocks · OE-6 Windows pipe properties · OE-7 audit persistence · OE-8 AutoCAD threading · OE-9 confirmation of C1–C12/I-1…I-5 · OE-10 randomness/key file · OE-11 differential fuzzing · **new:** OE-12 cost of per-frame HMAC at 1 MiB and under flood · OE-13 decoder state switch with real chunked reads (`auth_ok` and the first tagged frame in one read) · OE-14 .NET frame-vector agreement.

## 11. Remaining risks and Red Team findings

| ID | Finding | Rating | Status after the amendment |
|----|---------|--------|----------------------------|
| R-M1 | In-path modification, injection, replay, reordering, deletion, duplication, reflection of post-handshake frames | High (if in-path attackers are in scope) | **Closed by design** (110/110 and 8/8 + 8/8 in the experiment); unproven for any other implementation until OE-14 |
| R-M2 | Holder of `K` (same user, N-5) can derive every session key and forge frames | High | **Unchanged, out of scope** — the amendment protects against parties without `K`, not against the key holder |
| R-M3 | **No confidentiality** — frames are readable by anyone who can read the pipe | Low–Medium | Accepted: the OS pipe ACL is the control; an AEAD would need a new dependency (rejected, D5); the data (drawing content) is exposed to the LLM host anyway by design (RS-06) |
| R-M4 | Tail truncation / injected EOF (denial or hiding the end of a conversation) | Medium | MAC cannot detect it; **AM-PM-6** makes it detectable and audited (7/7); a denial remains a denial |
| R-M5 | Delay: an in-path peer can hold a frame back and deliver it later, in order | Low–Medium | Not prevented; request deadlines, heartbeat (15 s) and the response timeout bound the effect; no timestamps in frames |
| R-M6 | Implementation desync (off-by-one counter, counting only some frame kinds, switching mode early/late) | Medium (availability) | Fails closed; MT-25, vectors, mutation harness; OE-13 |
| R-M7 | Verify-after-parse or parse-on-error ordering bug | High if introduced | MT-17 spy test and a mutant for it |
| R-M8 | Key/label confusion (same key both directions, missing counter or length in the MAC) | High if introduced | MT-09/MT-12/MT-26 and the vectors |
| R-M9 | Authenticated peer floods the connector | Low–Medium | Unchanged (single in-flight request, deadlines, limits); load unmeasured (OE-12) |
| R-M10 | Counter/limit exhaustion | Low | 2³² frames per direction ⇒ `E_LIMIT` close; fresh keys per session |
| R-M11 | Side channels (timing of tag comparison) | Low–Medium | `hmac.compare_digest` + static check; **timing not measured** (OE-2) |
| R-M12 | Channel integrity mistaken for authorisation | Medium (design) | The approval protocol (human click in AutoCAD, payload-hash binding, single-use challenge) is **separate and still required**; a compromised *client* that holds `K` can still send requests — nothing in this amendment lets it commit |
| R-M13 | Another version bump before any deployment | Low | Explicit versioning per the owner rule; v1 and v2 are both withdrawn with no fallback |

**Verdict (my assessment).** Option A closes RT-A9 for every party that does not hold `K`, needs no new primitive or import, and is validated by a 110-attack experiment and a two-language agreement on the proposed vectors. It does **not** provide confidentiality, protect against a key holder, or replace the approval protocol, and it still needs the cross-language (.NET) and measurement evidence listed above before any transport work.

## 12. Decisions requested from the owner

| ID | Decision | Recommendation |
|----|----------|----------------|
| D1 | Version the change as `CCB-IPC/3` and withdraw `CCB-IPC/2` with no fallback (rather than amend v2 in place) | **Yes** |
| D2 | MAC design: tag after the exact payload bytes, MAC-before-parse, implicit counters, two direction keys (rather than an in-JSON MAC or an explicit counter) | **Yes** |
| D3 | Include the authenticated-end rule (`shutdown` in both directions; EOF without it audited as `abrupt_end`) | **Yes** |
| D4 | No encryption / no AEAD (would need a new dependency; confidentiality is not a goal) | **Yes** |
| D5 | New fatal error code `E_FRAME_AUTH` and the audit record `frame_auth_failure` | **Yes** |
| D6 | Authorise **G1A.2**: Python-only update of specification text, model, harness, tests and vectors per E2, no new imports, no runtime change | After D1–D5 |

**Stopped here.** Nothing will be implemented until you decide.
