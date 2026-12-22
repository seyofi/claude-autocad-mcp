# G1A.2 — per-message authentication implemented in the Python reference model (evidence report)

**Authorisation:** the owner's order of 2026-12-01 ("continue the build entirely, with full permissions"), interpreted and recorded in [`G1A2_AUTHORISATION_AND_DECISIONS.md`](G1A2_AUTHORISATION_AND_DECISIONS.md). It covers the implementation of `CCB-IPC/3` **in the Python reference model only**. It does **not** authorise the protocol freeze PF-01, any transport (G1B), the .NET connector, AutoCAD or drawing access (G2), a download, a configuration change, or a merge into `main`.
Related: [normative text (Annex N) and design evidence](G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL_R2.md) · [amended specification](AUTOCAD_CONNECTOR_PROTOCOL.md) · [decision sheet 01](G1A2_PMA_R2_DECISION_SHEET_01.md) · previous evidence: [G1A.1 (KG-1)](G1A1_KG1_AMENDMENT_EVIDENCE.md) (historical).

> **Scope held.** Python only; fake in-memory peer; **no** .NET, Windows named pipe, socket, file persistence, AutoCAD, PROPOSE/COMMIT, MCP tool, listener, dependency or permission. The MCP server, the tool registry (`cad_health_check` only) and the capability flags (all `False`) are untouched; the import allowance for `ipc_protocol` is unchanged (`base64, hashlib, hmac, math, re, secrets, struct`). The sealed IP-01 packages, references and run-1 evidence were not modified (a regression check is in §7). Nothing is merged into `main`.

> **Corrections of 2026-12-02 (owner-approved).** After the review package for commit `e85cd28` was built, the errata it listed were folded into this report (see [G1A2_ERRATA.md](G1A2_ERRATA.md)); the decision on a shutdown with a wrong `seq` was written into the specification (N-10.4 S-16) and pinned by a test, and the attack table now also covers the connector-to-client stream. Figures that describe the state at `e85cd28` are marked as such. **The protocol is not frozen and has not been independently verified.**

## 1. Acceptance checklist

| Item | Result | Evidence |
|------|--------|----------|
| `CCB-IPC/3` implemented as specified in Annex N | **DONE** | `framing.py` (magic `CCB3`, 32-byte tag, lazy decoder, one-way latch, incremental magic, header-decided size), `handshake.py` (labels, `session_keys`, key sanity filter, `generate_key`, v3 discovery record), `messages.py` (`v` = 3, `shutdown` valid in both directions with sender-specific reasons, `is_valid_shutdown`), `session.py` / `client.py` (tagged traffic, FIN half-close machine, grace timer, outcomes, audit events), `canonical.py` (floats refused), `audit.py` (allow-list), `errors.py` (`E_FRAME_AUTH`) |
| Vectors TV-06 / TV-07 / TV-08 reproduced by the production code | **PASS** | `T = 897f3d15…30db`, `session_secret = 821a9fff…fc56`, `K_c2s = 2d52cedd…24ba`, `K_s2c = b4f2f480…1fa4`; all 8 + 7 frame tags and both stream digests (`3be2c718…e57e`, `7ab29423…eb5b`) of TV-06: the client frames are emitted by the real client, the connector frames are built from the table and accepted by the real client; the 8 counter and 6 length boundary tags |
| Production decoder = straight-line receiver = sealed IP-01 reference | **PASS** | all **272** IP-01 cases, whole and byte-wise, reproduce the sealed reference verdicts, causes and accepted-payload digests exactly (`test_ip_p1_…`; this is consistency with the author's own reference, not an independent confirmation); verdict distribution `GRACEFUL` 7 · `E_FRAME_AUTH` 184 · `ABRUPT` 43 · `E_SEQ` 25 · `E_BAD_JSON` 7 · `E_FRAME_TOO_LARGE` 3 · `E_BAD_FRAME` 2 · `E_LIMIT` 1 |
| Permanent negative-test matrix of R2 §8 | **PASS** | FM / CT / ST / SD / IO / MT / KY / IP-P1 rows all have at least one test (enforced by `test_all_protocol_tests_pt01_to_pt35_and_limits_are_covered`); matrix in §8 |
| Exhaustive interleavings of concurrent shutdown and traffic | **PASS** | six scenarios: five named ones (**722 distinct states, 29 terminal**) and the variant SD-X1b (50 / 3), **772 / 32** in total (§3); every terminal state: both endpoints `TERMINATED` gracefully, queues empty, no failure audited, no request executed after a FIN, outcome `ANSWERED_*` exactly when the connector executed the request |
| Tests are sensitive to the defects they are meant to catch | **PASS** | **42 injected defects + 1 self-check, 43/43 killed** (`docs/audit/g1a2_evidence/`; §4) |
| All tests pass; existing tests green | **PASS** | 487 collected = 379 (G1A.1 state) + 108; see §3 |
| No capability flag change; no new MCP tool; no AutoCAD / drawing access; no transport | **PASS** | `git diff` shows no change to `server.py`, `config.py`, `tools/*`, `tests/test_security.py`, `.claude/*`, scripts or locks (§7); the isolation and no-transport guards pass |

## 2. What changed relative to the G1A.1 state

* **Library (`src/claude_cad_bridge/ipc_protocol/`, the same 10 files):** wire format `CCB2` → `CCB3` with a 32-byte HMAC tag on every frame after the handshake (counter implicit, per direction, consumed at production); direction keys derived from `K` and the session transcript (`K` itself never MACs a frame — enforced by a static test); the decoder is lazy and pull-based so the verdict cannot depend on chunking; after any fatal error **nothing** is sent (G1A.1 replied with an error frame); `shutdown` is a two-way half-close with a 5 s grace timer; every request ends in exactly one of `ANSWERED_OK`, `ANSWERED_ERROR:<code>`, `ABORTED_SESSION_ENDED`, `ABORTED_SESSION_FAILED`; new fatal audit-only error `E_FRAME_AUTH`; new audit events (`session_start`, `session_end`, `frame_auth_failure`, `abrupt_end`, `shutdown_sent`, `shutdown_received`, `schema_error`, `request_discarded`, `bytes_after_end`) with the allow-list fields `code`, `cause`, `counter`, `rx_counter`, `tx_counter`, `unanswered`.
* **Decisions of decision sheet 01 applied** (recorded in the authorisation document): receivers do not require canonical encoding; UUID v4 text is the exact lower-case hyphenated form; `cap = min(cap, 4194304)` first; floats and any non-integer number token → `E_BAD_JSON` (also refused by the encoder); `seq` ∈ [1, 2³¹−1]; `v` is the integer token 3; per-frame digests are SHA-256 of each payload, and the stream digest of a conversation is SHA-256 of the concatenated frames; a `shutdown`-typed message whose `reason` is not allowed for the sender (including a non-string) is simply not a FIN and never raises (O-5); at the reserved counter the test is "valid shutdown", not the `type` field (O-9).
* **Engineering decisions made while implementing** (new, disclosed): **D-G1A2-1** after `E_UNEXPECTED_MODIFICATION` the connector sends the answer (O-1) and then an explicit `shutdown(fault)` instead of closing silently; it also latches itself disabled. **D-G1A2-2** a top-level JSON value that is not an object is now `E_BAD_JSON` (fatal), as decision-sheet row 6 states for the stream receiver; in G1A.1 it was a non-fatal `E_SCHEMA`. **D-G1A2-3** the connector refuses `enable` and the client refuses to start with a key that fails the K-2 sanity filter (`E_INTERNAL` / `E_CONNECTOR_UNAVAILABLE`). **D-G1A2-4** a late byte after the 5 s frame deadline kills the frame even if `tick()` has not run, so the verdict does not depend on when the host calls the timer. **D-G1A2-5** the handshake cap check uses the schema worst cases measured here (`hello` 340, `hello_ack` 509, `auth` 153, `auth_ok` 199 bytes; the R2 design text quoted 521 for `hello_ack`, using limit values the schema does not allow — both are far below 4096). Further decisions **D-G1A2-6 … 17** are listed with their locations in [G1A2_ENGINEERING_DECISIONS.md](G1A2_ENGINEERING_DECISIONS.md). The owner approved D-G1A2-1, 2 and 6 as implemented and the session rule of D-G1A2-13 on 2026-12-02.
* **Causes recorded by the model beyond the list of N-10.3 (new, disclosed):** `heartbeat_lost` (no input for 15 s while neither direction has ended), `frame_timeout`, `handshake_timeout`, `eof_during_handshake`, `shutdown_before_auth` (a local shutdown before the latch ends the attempt silently), `bytes_after_fin`, `handshake_message_after_auth`. They are audit metadata only; none is ever sent on the wire.
* **Not modelled (unchanged from the design):** the concurrent writer lock (W-1, OE-15), real time, a transport and the client's own periodic `ping` (the host calls `ping()` on its timer).
* **Tests:** 379 → 487. Updated `protocol_support.py` (tagged helpers), `test_protocol_conformance.py` (95), `test_protocol_amendment.py` (55), `test_protocol_properties.py` (49), `test_protocol_traceability.py`; new `test_protocol_v3.py` (64), `test_protocol_v3_streams.py` (25), `protocol_rx_reference.py` (an independent straight-line receiver that imports nothing from the project).
* **Evidence:** `docs/audit/g1a2_evidence/` (mutation harness and its output). **Documents:** the amended specification, architecture, threat model and acceptance one-liners, this report, a historical banner on the G1A.1 report, README and CHANGELOG pointers.

## 3. Results

| Measure | Result |
|---------|--------|
| Full suite | at `e85cd28`: **487 passed** (379 before); the five CCB-IPC protocol test files contribute 288. After the corrections of 2026-12-02: **489 passed** (one test pins S-16, one adds the connector-direction attack table) |
| Vectors | TV-06 (15 frames, two stream digests), TV-07 (8 counters), TV-08 (6 lengths), the handshake values of TV-03 for `v` = 3, all reproduced; the 55-row NT-12 table digest `75950ca3…f9b9` is reproduced **by an independent implementation** (the R2 scratch model) as well as by the production code |
| IP-P1 | production decoder and the straight-line receiver agree with the sealed IP-01 reference on 272/272 cases, whole and byte-wise |
| Chunking | every 2-way split and byte-wise delivery of a genuine 8-frame stream, 300 random chunkings, the pipelined `auth` + first tagged frame at **every** split offset (ST-04): one verdict each |
| Attack table (MT-D1) | 265 mutations of a genuine 8-frame stream (1,223 bytes) (bit flips in magic / length / payload / tag, zeroed / stripped / truncated tags, length ±1 / 0 / `FFFFFFFF`, duplicate / swap / drop / replay / forge with random or foreign-counter tags, truncations at and inside every frame, bytes after the FIN): **none ends gracefully; nothing out of place is accepted**; the incremental decoder and the straight-line receiver agree on each, whole and byte-wise. Since 2026-12-02 the committed test also runs the connector-to-client stream (232 mutations). The rows that replay a frame after the FIN are caught by the bytes-after-FIN rule before any tag is computed; in-stream replay is exercised by the duplicate / swap rows |
| MAC before parse (IO-02) | the JSON parser is called only for authenticated payloads in every attack stream; exactly one MAC computation per received frame (no counter search) |
| Interleavings (SD-X1…X5) | X1 idle 38 states / 3 terminal · X2 request in transit 34 / 4 · X3 request in flight 41 / 3 · X4 nothing sent 11 / 1 · X5 everything free 598 / 18 (plus the variant X1b 50 / 3); reachable client outcomes in X5: exactly `ANSWERED_OK`, `ANSWERED_ERROR:E_CANCELLED`, `ANSWERED_ERROR:E_SHUTDOWN`, `ABORTED_SESSION_ENDED` |
| Write failure (IO-05) | a failure after every one of the 189 byte offsets of a request frame: sender `FAILED`, counter consumed and never reused, the peer accepts nothing and audits `eof_mid_frame` (or `eof_before_fin` at 0 bytes) |
| Allocation (IO-06) | a refused header followed by 8 MiB of junk: buffer 0 bytes, allocation peak < 256 KiB; a frame of exactly the cap holds at most 8 + cap + 32 bytes |

## 4. Mutation sensitivity of the tests

`python docs/audit/g1a2_evidence/mutation_harness.py` copies the package to a private temporary directory, injects **one** textual defect per run (tag not verified; tag without counter / length / label; receive counter not advanced; a ±1 counter window; parser before MAC; magic checked late; zero length allowed; cap not clamped; handshake cap enlarged; latch settable twice; frame timer disabled; late bytes accepted; `==` instead of a constant-time compare; same key both directions; label reuse; constant key accepted; session secret without `proof_c`; fatal error still answered; handshake messages accepted after the latch; reserved counter not enforced / not switched to; counter not consumed; bytes behind a FIN not judged / accepted; request executed after our FIN; no answer before the FIN; client FIN does not cancel; grace timer dead; `K` used as the frame key; wrong direction key; `ok_proof` / `proof_s` not verified; outcome overwritten; client never answers the FIN; upper-case / wrong-nibble UUIDs; client claims `disabled`; floats accepted; non-object top level as `E_SCHEMA`) and runs the five protocol test files against the copy. Result in `mutation_results.txt`: **control passes; 42 of 42 defects killed; the self-check mutant (protocol version token) is killed**, which proves that the tests ran against the mutated copy.

Run history (disclosed): the **first run reported all 40 mutants "SURVIVED"** — a defect of the harness, not of the tests: the temporary path was passed to pytest with Windows backslashes, so the real source was imported instead of the copy. I fixed it (forward slashes) and added the self-check mutant M00, which aborts the run if it is not killed. The corrected run left **M37 (upper-case UUID accepted) alive**: the mutation had widened only the first hexadecimal group, which no test exercises in isolation, so the mutation was too weak, not the tests; I replaced it with a complete widening and added M41 / M42 (version and variant nibble); the final run kills all.

## 5. Property status after G1A.2

| Status | Properties |
|--------|-----------|
| **Executed by the author's tests** [T] (model only; not an independent verification) | every frame after the handshake is authenticated against its exact bytes, its direction and its position; replay, reorder, drop, duplicate, injection, reflection and cross-session replay all fail with `E_FRAME_AUTH` after exactly one MAC; unauthenticated bytes never reach the JSON parser; the verdict never depends on chunking; no size above the cap (4096 handshake, 1 MiB default, 4 MiB hard) is accepted from the header on; the latch is local, one-way and cannot be cleared by any input; nothing is sent after a fatal error; the half-close machine ends gracefully in every explored ordering; a request is executed only before the connector's FIN; outcomes are set once; `K` is used for exactly four computations; the audit trail carries no key, tag, proof, transcript or payload |
| **Documented, not proven by tests** [D] | the cryptographic soundness of the key schedule (HMAC-SHA-256 domain separation, no key reuse across roles); the claim that a tag of 256 bits is sufficient |
| **Inferred** [I] | that the same design is implementable in .NET without drift (the R2 Node.js cross-check and the sealed IP-01 run 1 support it; nothing in `src/` is .NET) |
| **Not verified** [U] | real threading and lock behaviour (register item OE-15); timing side channels (OE-2); the named pipe, its ACL, peer identity and key-file protection (G1B/G2, human host verification HV-01…06); a second independent implementation from the amended text (IP-01 run 2, parked) |

## 6. Red Team of this implementation

| Attack / failure | Outcome |
|------------------|---------|
| Same-user process without `K` writes to the pipe | cannot produce a valid tag: `E_FRAME_AUTH`, session ends, audited with the counter only (defence in depth; the pipe DACL and `K` protection remain the primary controls) |
| In-path party flips, drops, duplicates, reorders, replays, truncates or injects | detected as `E_FRAME_AUTH`, `E_SEQ`, or an audited abrupt end; truncation is never graceful (attack table) |
| Downgrade to `CCB2` / `CCB1`, or "no MAC" mode | no such mode: a wrong magic is `E_BAD_FRAME`; `v` 1 / 2 are `E_VERSION_UNSUPPORTED`; the latch has no clearing path (static + 500 random inputs) |
| Allocation attack before authentication | size decided from the 8-byte header; handshake frames ≤ 4096; ≤ 8 + cap + 32 bytes per frame |
| Slow-loris on the tag | the 5 s frame timer covers the tag; late bytes kill the frame |
| Counter exhaustion | the last counter value is reserved for `shutdown(limit)`; a receiver ends with `E_LIMIT` on anything else (white-box with a small limit; 2³² frames are not generated) |
| A crash through a malformed `shutdown` | not a FIN, a schema error, no exception (O-5) |
| Key reuse / weak key | `generate_key` fails closed; constant keys are refused by both ends |
| **Residual** | a holder of `K` can forge frames in both directions (no forward secrecy, K-11); an in-path party can still stop or delay traffic (availability is not in scope); the host-level race between the transport and the writer lock (W-1) is not modelled |

## 7. Regression check of what must not change

* `git diff 8161295..e85cd28 -- src/claude_cad_bridge/server.py src/claude_cad_bridge/config.py src/claude_cad_bridge/tools tests/test_security.py .claude scripts requirements-*.txt` (since the branch point) is empty; relative to `main`, `tests/test_security.py` differs by the import allowance added at G1A (`fdfbca1`); the import guard passes unchanged; `ipc_protocol` still has exactly 10 modules and no transport, file, socket or CAD reference.
* `docs/audit/pma_r2_evidence/` (sealed packages 001 and 002, references, the run-1 comparison, the pre-registered run-2 tool, the frozen manifests) is byte-identical to the commit before G1A.2.
* The flaky process-cleanup test stays a separate item (FT-01); it did not fail in any run recorded here.

## 8. Traceability matrix

Generated from the `Requirement:` lines of the protocol tests and compared with the tests by `tests/test_protocol_traceability.py`; regenerate by running the helper described there if a test changes.

<!-- MATRIX:BEGIN -->
| Requirement | Tests (functions in `tests/test_protocol_*.py`) |
|---|---|
| PT-01 | `test_pt01_tv01_ping_frame_and_pong_echo` |
| PT-02 | `test_pt02_bad_magic_closes_connection`, `test_pt02_magic_is_checked_as_soon_as_a_differing_byte_arrives` |
| PT-03 | `test_pt03_oversize_header_is_refused_before_any_body_is_buffered`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| PT-04 | `test_pt04_stalled_body_times_out_on_the_virtual_clock` |
| PT-05 | `test_pt05_header_trickle_is_closed_within_five_seconds` |
| PT-06 | `test_pt06_invalid_utf8_bom_and_lone_surrogates` |
| PT-07 | `test_pt07_duplicate_and_illegal_keys` |
| PT-08 | `test_pt08_floats_are_refused_everywhere_in_the_protocol`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers`, `test_pt08_top_level_must_be_an_object` |
| PT-09 | `test_pt09_depth_string_and_array_limits_are_exact` |
| PT-10 | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_fuzz_mutated_authenticated_requests_never_execute_without_passing_the_schema`, `test_fuzz_validator_only_ever_raises_protocol_errors`, `test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number`, `test_pt10_schema_violations_are_rejected_and_never_executed` |
| PT-11 | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
| PT-12 | `test_pt12_right_proof_with_foreign_session_id_is_refused`, `test_pt12_wrong_proofs_throttle_and_lock_authentication` |
| PT-13 | `test_pt13_reflected_connector_proof_is_not_accepted` |
| PT-14 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_fuzz_unauthenticated_sessions_never_start_a_handler`, `test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication` |
| PT-15 | `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| PT-16 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_pt16_duplicate_request_id_is_not_executed_twice` |
| PT-17 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number`, `test_pt17_sequence_gaps_and_regressions_are_fatal` |
| PT-18 | `test_nt19_a_recorded_amended_handshake_cannot_be_replayed`, `test_pt18_replaying_a_recorded_session_is_useless` |
| PT-19 | `test_pt10_schema_violations_are_rejected_and_never_executed`, `test_pt19_class_ceiling_and_reserved_message_types` |
| PT-20 | `test_pt20_declared_class_must_match_the_connector_table` |
| PT-21 | `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler` |
| PT-22 | `test_pt22_second_connection_model_and_enable_state` |
| PT-23 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_pt23_only_one_request_in_flight_and_control_messages_still_work` |
| PT-24 | `test_pt24_deadline_aborts_work_at_a_slice_boundary` |
| PT-25 | `test_pt25_cancel_aborts_the_running_request_only` |
| PT-26 | `test_pt26_heartbeat_loss_closes_and_aborts_work` |
| PT-27 | `test_pt27_restart_creates_a_new_session_and_old_identifiers_are_useless` |
| PT-28 | `test_pt28_stale_discovery_record_and_backoff_schedule` |
| PT-29 | `test_pt29_named_pipe_squatting_is_not_testable_with_a_fake_peer` |
| PT-30 | `test_pt30_truncation_cursor_binding_and_response_cap` |
| PT-31 | `test_audit_sink_failure_refuses_and_does_not_extend_the_chain`, `test_pt31_audit_failure_refuses_the_operation_before_execution` |
| PT-32 | `test_pt32_peer_identity_checks_are_modelled_as_heuristics` |
| PT-33 | `test_pt33_tv02_canonicalisation_and_hash_vectors`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
| PT-34 | `test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses`, `test_pt01_tv01_ping_frame_and_pong_echo`, `test_pt10_schema_violations_are_rejected_and_never_executed`, `test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing` |
| PT-35 | `test_pt35_build_target_mismatch_refuses_enable` |
| NT-01 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-02 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-03 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-04 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-05 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-06 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted` |
| NT-07 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-08 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-09 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` |
| NT-10 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated` |
| NT-11 | `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated` |
| NT-12 | `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated`, `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs` |
| NT-13 | `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_pt13_reflected_connector_proof_is_not_accepted` |
| NT-14 | `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected` |
| NT-15 | `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected` |
| NT-16 | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
| NT-17 | `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`, `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted`, `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated` |
| NT-18 | `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated`, `test_nt18_a_naive_client_cannot_be_authenticated_to_the_connector_after_a_hello_rewrite` |
| NT-19 | `test_nt19_a_recorded_amended_handshake_cannot_be_replayed` |
| NT-20 | `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry` |
| NT-21 | `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object` |
| NT-22 | `test_nt22_a_non_conformant_canonical_writer_fails_closed` |
| NT-23 | `test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one`, `test_pt12_right_proof_with_foreign_session_id_is_refused` |
| NT-24 | `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison` |
| NT-25 | `test_io09_every_authenticator_comparison_is_constant_time_by_construction`, `test_nt25_proof_comparison_is_constant_time_by_construction` |
| NT-26 | `test_nt26_the_key_is_used_with_four_distinct_labels_only` |
| AM-1 | `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`, `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated`, `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs`, `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt18_a_naive_client_cannot_be_authenticated_to_the_connector_after_a_hello_rewrite`, `test_nt26_the_key_is_used_with_four_distinct_labels_only`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-2 | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-3 | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
| AM-4 | `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison` |
| AM-5 | `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-6 | `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object`, `test_nt22_a_non_conformant_canonical_writer_fails_closed` |
| L-01 | `test_pt01_tv01_ping_frame_and_pong_echo`, `test_pt02_bad_magic_closes_connection`, `test_pt02_magic_is_checked_as_soon_as_a_differing_byte_arrives` |
| L-02 | `test_fuzz_decoder_never_raises_never_over_buffers_and_is_chunking_invariant`, `test_pt03_oversize_header_is_refused_before_any_body_is_buffered`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| L-03 | `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` |
| L-04 | `test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag`, `test_pt04_stalled_body_times_out_on_the_virtual_clock`, `test_pt05_header_trickle_is_closed_within_five_seconds` |
| L-05 | `test_l05_handshake_must_complete_within_five_seconds` |
| L-06 | `test_pt09_depth_string_and_array_limits_are_exact` |
| L-07 | `test_pt09_depth_string_and_array_limits_are_exact` |
| L-08 | `test_pt08_top_level_must_be_an_object`, `test_pt09_depth_string_and_array_limits_are_exact` |
| L-09 | `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt07_duplicate_and_illegal_keys` |
| L-10 | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt08_floats_are_refused_everywhere_in_the_protocol`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` |
| L-11 | `test_pt06_invalid_utf8_bom_and_lone_surrogates` |
| L-12 | `test_pt26_heartbeat_loss_closes_and_aborts_work` |
| TV-01 | `test_pt01_tv01_ping_frame_and_pong_echo` |
| TV-02 | `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt33_tv02_canonicalisation_and_hash_vectors` |
| TV-03 | `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs`, `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object`, `test_pt13_reflected_connector_proof_is_not_accepted`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| TV-04 | `test_pt33_tv02_canonicalisation_and_hash_vectors`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
| TV-06 | `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end`, `test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream` |
| TV-07 | `test_tv07_counter_encoding_boundary` |
| TV-08 | `test_tv08_length_encoding_boundary` |
| TV-09 | `test_ip_p1_two_receivers_agree_with_the_sealed_ip01_reference_on_all_272_cases` |
| AC-05 | `test_pt33_tv02_canonicalisation_and_hash_vectors` |
| AC-11 | `test_fuzz_mutated_authenticated_requests_never_execute_without_passing_the_schema`, `test_pt19_class_ceiling_and_reserved_message_types`, `test_pt20_declared_class_must_match_the_connector_table` |
| AC-16 | `test_read_only_violation_latch_disables_the_connector` |
| AC-17 | `test_session_audit_covers_decisions_without_content` |
| AC-18 | `test_sanitiser_strips_control_bidi_and_zero_width_and_truncates` |
| AC-23 | `test_client_rejects_a_forged_connector_proof`, `test_fuzz_unauthenticated_sessions_never_start_a_handler` |
| AC-25 | `test_fuzz_decoder_never_raises_never_over_buffers_and_is_chunking_invariant`, `test_fuzz_mutated_authenticated_requests_never_execute_without_passing_the_schema`, `test_fuzz_validator_only_ever_raises_protocol_errors` |
| AC-26 | `test_pt24_deadline_aborts_work_at_a_slice_boundary` |
| AC-28 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_pt16_duplicate_request_id_is_not_executed_twice`, `test_pt18_replaying_a_recorded_session_is_useless` |
| AC-29 | `test_fuzz_message_sequences_keep_the_session_invariants`, `test_pt23_only_one_request_in_flight_and_control_messages_still_work` |
| AC-30 | `test_pt26_heartbeat_loss_closes_and_aborts_work`, `test_pt27_restart_creates_a_new_session_and_old_identifiers_are_useless`, `test_pt28_stale_discovery_record_and_backoff_schedule` |
| AC-31 | `test_pt25_cancel_aborts_the_running_request_only` |
| AC-32 | `test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses` |
| AC-33 | `test_pt12_wrong_proofs_throttle_and_lock_authentication` |
| AC-40 | `test_audit_sink_failure_refuses_and_does_not_extend_the_chain`, `test_pt31_audit_failure_refuses_the_operation_before_execution` |
| AC-41 | `test_audit_tamper_detection_pinpoints_the_first_bad_record`, `test_fuzz_audit_single_mutation_is_always_detected`, `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
| AC-42 | `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it`, `test_the_unauthenticated_audit_head_of_auth_ok_is_never_an_anchor` |
| AC-43 | `test_audit_records_are_metadata_only`, `test_session_audit_covers_decisions_without_content` |
| AC-51 | `test_pt30_truncation_cursor_binding_and_response_cap` |
| AC-53 | `test_pt28_stale_discovery_record_and_backoff_schedule` |
| AC-82 | `test_pt35_build_target_mismatch_refuses_enable` |
| CTL-01 | `test_pt19_class_ceiling_and_reserved_message_types` |
| CTL-07 | `test_idle_auto_disable_after_an_hour_without_requests` |
| CTL-10 | `test_pt32_peer_identity_checks_are_modelled_as_heuristics` |
| CTL-11 | `test_client_rejects_a_forged_connector_proof`, `test_fuzz_unauthenticated_sessions_never_start_a_handler` |
| CTL-13 | `test_client_bounds_the_parameters_the_proof_does_not_authenticate`, `test_pt35_build_target_mismatch_refuses_enable` |
| CTL-15 | `test_pt30_truncation_cursor_binding_and_response_cap`, `test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing`, `test_sanitiser_strips_control_bidi_and_zero_width_and_truncates` |
| CTL-17 | `test_read_only_violation_latch_disables_the_connector` |
| CTL-18 | `test_audit_records_are_metadata_only` |
| CTL-19 | `test_audit_records_are_metadata_only`, `test_audit_tamper_detection_pinpoints_the_first_bad_record`, `test_fuzz_audit_single_mutation_is_always_detected`, `test_pt31_audit_failure_refuses_the_operation_before_execution`, `test_sd16_the_audit_trail_never_contains_keys_tags_payloads_proofs_or_transcripts`, `test_session_audit_covers_decisions_without_content`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
| CTL-20 | `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it`, `test_the_unauthenticated_audit_head_of_auth_ok_is_never_an_anchor` |
| CTL-30 | `test_connector_disable_notifies_the_client_and_ends_gracefully` |
| KG-1 | `test_client_bounds_the_parameters_the_proof_does_not_authenticate`, `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`, `test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted`, `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs` |
| FM-01 | `test_pt02_bad_magic_closes_connection` |
| FM-02 | `test_pt02_magic_is_checked_as_soon_as_a_differing_byte_arrives` |
| FM-04 | `test_fm04_fm05_zero_length_is_decided_from_the_header_and_one_byte_is_not_json` |
| FM-05 | `test_fm04_fm05_zero_length_is_decided_from_the_header_and_one_byte_is_not_json` |
| FM-06 | `test_io06_the_allocation_bound_holds_for_refused_and_for_maximal_frames`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| FM-07 | `test_io06_the_allocation_bound_holds_for_refused_and_for_maximal_frames`, `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` |
| FM-08 | `test_fm08_a_configured_cap_above_the_hard_ceiling_is_clamped` |
| FM-09 | `test_fm09_a_tag_that_is_missing_short_or_wrong` |
| FM-10 | `test_pt06_invalid_utf8_bom_and_lone_surrogates`, `test_pt07_duplicate_and_illegal_keys`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` |
| FM-11 | `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates` |
| FM-12 | `test_fm13_worst_case_handshake_frames_fit_far_below_the_handshake_cap`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| FM-13 | `test_fm13_worst_case_handshake_frames_fit_far_below_the_handshake_cap` |
| CT-01 | `test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each` |
| CT-02 | `test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each` |
| CT-03 | `test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each` |
| CT-04 | `test_ct04_counters_are_per_direction_and_unrelated_to_seq`, `test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream` |
| CT-05 | `test_ct05_the_sender_switches_to_shutdown_limit_at_the_reserved_counter`, `test_ct05c_the_client_answers_a_ping_with_shutdown_limit_at_the_reserved_counter`, `test_tv07_counter_encoding_boundary` |
| CT-05b | `test_ct05b_an_authenticated_frame_other_than_shutdown_at_the_reserved_counter_is_fatal` |
| CT-06 | `test_ct06_a_connector_at_the_reserved_counter_sends_shutdown_limit_instead_of_its_answer` |
| CT-07 | `test_ct07_nothing_may_follow_the_reserved_counter` |
| CT-08 | `test_ct08_ct09_frames_of_another_session_and_reflected_frames_never_verify`, `test_pt18_replaying_a_recorded_session_is_useless` |
| CT-09 | `test_ct08_ct09_frames_of_another_session_and_reflected_frames_never_verify` |
| ST-01 | `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end`, `test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream` |
| ST-02 | `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates` |
| ST-02b | `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates` |
| ST-03 | `test_st03_a_tagged_frame_where_a_handshake_frame_is_expected_is_refused` |
| ST-04 | `test_st04_auth_and_the_first_tagged_frame_in_one_write_give_one_outcome_for_every_split` |
| ST-05 | `test_st05_handshake_messages_after_the_latch_are_fatal` |
| ST-06 | `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
| ST-07 | `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry` |
| ST-08 | `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry` |
| ST-09 | `test_st09_st10_the_latch_is_one_way_and_no_code_path_clears_it` |
| ST-10 | `test_st09_st10_the_latch_is_one_way_and_no_code_path_clears_it` |
| ST-11 | `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry` |
| SD-01 | `test_n8_a_valid_shutdown_has_exactly_the_documented_members_for_each_sender`, `test_sd01_a_client_initiated_shutdown_ends_both_directions_gracefully`, `test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream` |
| SD-02 | `test_connector_disable_notifies_the_client_and_ends_gracefully`, `test_idle_auto_disable_after_an_hour_without_requests`, `test_sd02_a_connector_initiated_shutdown_ends_both_directions_gracefully` |
| SD-03 | `test_sd03_simultaneous_shutdown_has_no_tie_break_and_no_role_asymmetry` |
| SD-04 | `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` |
| SD-04b | `test_sd04b_a_half_closed_connector_still_answers_its_request_in_flight_and_then_finishes` |
| SD-05 | `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` |
| SD-05b | `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` |
| SD-06 | `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` |
| SD-07 | `test_sd04b_a_half_closed_connector_still_answers_its_request_in_flight_and_then_finishes` |
| SD-08 | `test_read_only_violation_latch_disables_the_connector`, `test_sd08_a_local_shutdown_answers_the_request_in_flight_before_the_fin` |
| SD-09 | `test_ct06_a_connector_at_the_reserved_counter_sends_shutdown_limit_instead_of_its_answer`, `test_sd09_a_request_that_crosses_the_connectors_shutdown_is_never_executed` |
| SD-10 | `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-10a | `test_pt26_heartbeat_loss_closes_and_aborts_work`, `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-10b | `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-10c | `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-10d | `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-10e | `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` |
| SD-11 | `test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter` |
| SD-12 | `test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter` |
| SD-13 | `test_o5_a_shutdown_with_a_reason_that_is_not_allowed_is_not_a_fin_and_never_raises`, `test_s16_the_connector_takes_a_shutdown_as_a_fin_only_with_the_next_seq_and_a_new_id`, `test_s8_an_invalid_shutdown_schema_is_never_a_fin` |
| SD-14 | `test_sd14_sd15_outcomes_are_set_once_and_never_change` |
| SD-15 | `test_sd14_sd15_outcomes_are_set_once_and_never_change` |
| SD-16 | `test_sd16_the_audit_trail_never_contains_keys_tags_payloads_proofs_or_transcripts` |
| SD-X1 | `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` |
| SD-X2 | `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` |
| SD-X3 | `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` |
| SD-X4 | `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` |
| SD-X5 | `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` |
| IO-01 | `test_io01_io03_the_verdict_never_depends_on_how_the_stream_was_chunked`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_st04_auth_and_the_first_tagged_frame_in_one_write_give_one_outcome_for_every_split` |
| IO-02 | `test_io02_mac_before_parse_the_parser_only_ever_sees_authenticated_payloads`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully` |
| IO-03 | `test_io01_io03_the_verdict_never_depends_on_how_the_stream_was_chunked` |
| IO-04 | `test_io04_io05_partial_writes_deliver_identical_bytes_and_a_write_failure_at_any_offset_ends_the_sender`, `test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter` |
| IO-05 | `test_io04_io05_partial_writes_deliver_identical_bytes_and_a_write_failure_at_any_offset_ends_the_sender`, `test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter` |
| IO-06 | `test_io06_the_allocation_bound_holds_for_refused_and_for_maximal_frames`, `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` |
| IO-07 | `test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag`, `test_pt04_stalled_body_times_out_on_the_virtual_clock` |
| IO-08 | `test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag` |
| IO-09 | `test_io09_every_authenticator_comparison_is_constant_time_by_construction` |
| IO-10 | `test_io10_parser_state_there_is_no_resynchronisation_and_no_residue` |
| MT-D1 | `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully` |
| KY-01 | `test_ky01_the_key_sanity_filter_refuses_constant_and_malformed_keys`, `test_pt28_stale_discovery_record_and_backoff_schedule` |
| KY-02 | `test_ky02_every_enable_generates_a_fresh_key_and_a_failing_generator_fails_closed` |
| KY-03 | `test_ky03_k_is_used_only_for_the_four_computations_of_the_usage_register` |
| IP-P1 | `test_ip_p1_two_receivers_agree_with_the_sealed_ip01_reference_on_all_272_cases` |
| E_AUDIT_UNAVAILABLE | `test_audit_sink_failure_refuses_and_does_not_extend_the_chain`, `test_pt31_audit_failure_refuses_the_operation_before_execution` |
| E_AUTH | `test_client_rejects_a_forged_connector_proof`, `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt19_a_recorded_amended_handshake_cannot_be_replayed`, `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_nt22_a_non_conformant_canonical_writer_fails_closed`, `test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one`, `test_nt25_proof_comparison_is_constant_time_by_construction`, `test_pt12_right_proof_with_foreign_session_id_is_refused`, `test_pt12_wrong_proofs_throttle_and_lock_authentication`, `test_pt13_reflected_connector_proof_is_not_accepted`, `test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication`, `test_pt18_replaying_a_recorded_session_is_useless`, `test_st03_a_tagged_frame_where_a_handshake_frame_is_expected_is_refused`, `test_st05_handshake_messages_after_the_latch_are_fatal`, `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry`, `test_st09_st10_the_latch_is_one_way_and_no_code_path_clears_it` |
| E_AUTH_THROTTLED | `test_pt12_wrong_proofs_throttle_and_lock_authentication` |
| E_BAD_FRAME | `test_fm09_a_tag_that_is_missing_short_or_wrong`, `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates`, `test_io04_io05_partial_writes_deliver_identical_bytes_and_a_write_failure_at_any_offset_ends_the_sender`, `test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag`, `test_io10_parser_state_there_is_no_resynchronisation_and_no_residue`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt02_bad_magic_closes_connection`, `test_pt04_stalled_body_times_out_on_the_virtual_clock`, `test_st03_a_tagged_frame_where_a_handshake_frame_is_expected_is_refused` |
| E_BAD_JSON | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_fm04_fm05_zero_length_is_decided_from_the_header_and_one_byte_is_not_json`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_pt06_invalid_utf8_bom_and_lone_surrogates`, `test_pt07_duplicate_and_illegal_keys`, `test_pt08_floats_are_refused_everywhere_in_the_protocol`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers`, `test_pt08_top_level_must_be_an_object`, `test_s8_an_invalid_shutdown_schema_is_never_a_fin` |
| E_BUSY | `test_pt23_only_one_request_in_flight_and_control_messages_still_work` |
| E_BUSY_CLIENT | `test_pt22_second_connection_model_and_enable_state` |
| E_CANCELLED | `test_pt25_cancel_aborts_the_running_request_only`, `test_sd04b_a_half_closed_connector_still_answers_its_request_in_flight_and_then_finishes` |
| E_CLASS_FORBIDDEN | `test_pt19_class_ceiling_and_reserved_message_types` |
| E_CLASS_MISMATCH | `test_pt20_declared_class_must_match_the_connector_table` |
| E_CLIENT_REJECTED | `test_pt32_peer_identity_checks_are_modelled_as_heuristics` |
| E_CONNECTOR_DISABLED | `test_pt22_second_connection_model_and_enable_state` |
| E_CONNECTOR_UNAVAILABLE | `test_ky01_the_key_sanity_filter_refuses_constant_and_malformed_keys`, `test_pt28_stale_discovery_record_and_backoff_schedule` |
| E_DOC_CHANGED | `test_pt30_truncation_cursor_binding_and_response_cap` |
| E_DOC_CLOSED | `test_tool_level_errors_are_passed_through_with_fixed_text` |
| E_DOC_NOT_FOUND | `test_tool_level_errors_are_passed_through_with_fixed_text` |
| E_FRAME_AUTH | `test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each`, `test_ct08_ct09_frames_of_another_session_and_reflected_frames_never_verify`, `test_e_frame_auth_is_a_fatal_audit_only_code`, `test_fm09_a_tag_that_is_missing_short_or_wrong`, `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_pt18_replaying_a_recorded_session_is_useless`, `test_sd14_sd15_outcomes_are_set_once_and_never_change` |
| E_FRAME_TOO_LARGE | `test_fm08_a_configured_cap_above_the_hard_ceiling_is_clamped`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_pt03_oversize_header_is_refused_before_any_body_is_buffered`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| E_INTERNAL | `test_ky01_the_key_sanity_filter_refuses_constant_and_malformed_keys`, `test_ky02_every_enable_generates_a_fresh_key_and_a_failing_generator_fails_closed`, `test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing` |
| E_LIMIT | `test_ct05_the_sender_switches_to_shutdown_limit_at_the_reserved_counter`, `test_ct05b_an_authenticated_frame_other_than_shutdown_at_the_reserved_counter_is_fatal`, `test_ct05c_the_client_answers_a_ping_with_shutdown_limit_at_the_reserved_counter`, `test_ct06_a_connector_at_the_reserved_counter_sends_shutdown_limit_instead_of_its_answer`, `test_pt30_truncation_cursor_binding_and_response_cap`, `test_replay_set_is_bounded` |
| E_PIPE_SQUATTED | `test_pt29_named_pipe_squatting_is_not_testable_with_a_fake_peer` |
| E_REPLAY | `test_pt16_duplicate_request_id_is_not_executed_twice`, `test_s16_the_connector_takes_a_shutdown_as_a_fin_only_with_the_next_seq_and_a_new_id` |
| E_SCHEMA | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses`, `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison`, `test_o5_a_shutdown_with_a_reason_that_is_not_allowed_is_not_a_fin_and_never_raises`, `test_pt09_depth_string_and_array_limits_are_exact`, `test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number`, `test_pt10_schema_violations_are_rejected_and_never_executed`, `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler`, `test_s8_an_invalid_shutdown_schema_is_never_a_fin` |
| E_SEQ | `test_ct07_nothing_may_follow_the_reserved_counter`, `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully`, `test_pt17_sequence_gaps_and_regressions_are_fatal`, `test_s16_the_connector_takes_a_shutdown_as_a_fin_only_with_the_next_seq_and_a_new_id`, `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` |
| E_SHUTDOWN | `test_connector_disable_notifies_the_client_and_ends_gracefully`, `test_idle_auto_disable_after_an_hour_without_requests`, `test_sd01_a_client_initiated_shutdown_ends_both_directions_gracefully`, `test_sd02_a_connector_initiated_shutdown_ends_both_directions_gracefully`, `test_sd08_a_local_shutdown_answers_the_request_in_flight_before_the_fin` |
| E_TARGET_MISMATCH | `test_pt35_build_target_mismatch_refuses_enable` |
| E_TIMEOUT | `test_pt24_deadline_aborts_work_at_a_slice_boundary` |
| E_UNEXPECTED_MODIFICATION | `test_read_only_violation_latch_disables_the_connector` |
| E_UNKNOWN_TOOL | `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler` |
| E_VERSION_UNSUPPORTED | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
<!-- MATRIX:END -->

## 9. Threat table

<!-- THREATS:BEGIN -->
| Test | Threat addressed |
|---|---|
| `test_pt01_tv01_ping_frame_and_pong_echo` | frame-format ambiguity; correlation confusion. |
| `test_pt02_bad_magic_closes_connection` | protocol confusion / desynchronisation, injection of foreign protocols, downgrade to a withdrawn version. |
| `test_pt02_magic_is_checked_as_soon_as_a_differing_byte_arrives` | waiting for a full header while a hostile peer trickles garbage. |
| `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` | memory exhaustion via a hostile length prefix (4 GiB claim). |
| `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` | off-by-one in the size limit. |
| `test_pt04_stalled_body_times_out_on_the_virtual_clock` | slow-loris holding the single connection slot. |
| `test_pt05_header_trickle_is_closed_within_five_seconds` | slow-loris on the 8-byte header (one byte per second). |
| `test_pt06_invalid_utf8_bom_and_lone_surrogates` | parser differentials through invalid encodings (authenticated payload, so only the JSON can be wrong). |
| `test_pt07_duplicate_and_illegal_keys` | duplicate-key ambiguity (first-wins vs last-wins), key smuggling. |
| `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` | non-finite numbers poisoning arithmetic; trailing-data and syntax-extension ambiguity. |
| `test_pt08_floats_are_refused_everywhere_in_the_protocol` | cross-language number ambiguity (1e3 versus 1000.0, 3.0 as an integer). |
| `test_pt08_top_level_must_be_an_object` | structural confusion (an authenticated peer sending a bare array, string, number, null or boolean). |
| `test_pt09_depth_string_and_array_limits_are_exact` | parser resource exhaustion by nesting, long strings, huge arrays. |
| `test_pt10_schema_violations_are_rejected_and_never_executed` | parameter smuggling (approved/confirmed/force), type confusion, look-alike ids. |
| `test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number` | sequence confusion through bool/zero/negative/string/oversized seq values. |
| `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` | protocol downgrade to the withdrawn versions 1 and 2 / version confusion. |
| `test_pt12_wrong_proofs_throttle_and_lock_authentication` | online guessing of the handshake proof. |
| `test_pt12_right_proof_with_foreign_session_id_is_refused` | session splicing (proof of one session presented for another). |
| `test_pt13_reflected_connector_proof_is_not_accepted` | reflection / role confusion (the connector's own proof returned as the client's). |
| `test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication` | unauthenticated use of the request path; skipping the handshake. |
| `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` | proof construction drift (labels, transcript members, pid order, key confirmation, key schedule). |
| `test_pt16_duplicate_request_id_is_not_executed_twice` | replay of an authenticated request within a session. |
| `test_pt17_sequence_gaps_and_regressions_are_fatal` | message reordering, dropping and re-injection. |
| `test_pt18_replaying_a_recorded_session_is_useless` | replay of captured frames (hello/auth/requests) into a new connection. |
| `test_pt19_class_ceiling_and_reserved_message_types` | class escalation; PROPOSE/COMMIT and approval messages must not exist in v1. |
| `test_pt20_declared_class_must_match_the_connector_table` | a client lying about the class of a tool. |
| `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler` | homoglyph / case / whitespace look-alikes of a real tool name. |
| `test_pt22_second_connection_model_and_enable_state` | connection hijack by a second client. MODEL ONLY: the OS refusal is simulated. |
| `test_pt23_only_one_request_in_flight_and_control_messages_still_work` | pipelining / request flooding of the main-thread executor. |
| `test_pt24_deadline_aborts_work_at_a_slice_boundary` | unbounded work holding the AutoCAD main thread (hang). |
| `test_pt25_cancel_aborts_the_running_request_only` | stuck work that cannot be stopped; cancel aimed at another request. |
| `test_pt26_heartbeat_loss_closes_and_aborts_work` | half-dead peer keeping the only connection slot and a pending task. |
| `test_pt27_restart_creates_a_new_session_and_old_identifiers_are_useless` | session resumption / identifier reuse after a restart. |
| `test_pt28_stale_discovery_record_and_backoff_schedule` | connecting to a stale/crashed instance; retry storms. |
| `test_pt29_named_pipe_squatting_is_not_testable_with_a_fake_peer` | pipe squatting. |
| `test_pt30_truncation_cursor_binding_and_response_cap` | oversized results; cursor reuse across documents/arguments. |
| `test_pt31_audit_failure_refuses_the_operation_before_execution` | un-audited reads (audit disabled by filling the disk, revoking rights). |
| `test_pt32_peer_identity_checks_are_modelled_as_heuristics` | a different process presenting as the MCP server. MODEL: the OS facts are injected; they are not verified. |
| `test_pt33_tv02_canonicalisation_and_hash_vectors` | canonicalisation drift that would make hashes/approvals ambiguous. |
| `test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing` | information disclosure through error text (paths, exception messages, injected strings). |
| `test_pt35_build_target_mismatch_refuses_enable` | loading a .NET 8 build into a .NET 10 host (fail closed). |
| `test_read_only_violation_latch_disables_the_connector` | a read path that changed the database must stop the connector. |
| `test_tool_level_errors_are_passed_through_with_fixed_text` | handler errors must keep the session usable and must not alter the message text. |
| `test_idle_auto_disable_after_an_hour_without_requests` | a forgotten, still-enabled connector keeping drawing access open. |
| `test_replay_set_is_bounded` | memory growth through an unbounded set of remembered ids. |
| `test_connector_disable_notifies_the_client_and_ends_gracefully` | kill switch must reach a connected client and stop the session. |
| `test_booleans_floats_and_strings_are_never_accepted_as_integers` | type confusion (Python treats True as 1; JSON 1.0 and "1" are not integers). |
| `test_l05_handshake_must_complete_within_five_seconds` | connection-slot exhaustion by a client that never finishes the handshake (pre-auth slow-loris). |
| `test_tv04_chain_vectors_and_a_clean_chain_verifies` | undetectable modification of audit history. |
| `test_audit_tamper_detection_pinpoints_the_first_bad_record` | audit tampering (edit, delete, reorder, forge, duplicate, reformat) by a same-user process. |
| `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it` | truncating the tail of the log to hide recent activity. |
| `test_audit_records_are_metadata_only` | drawing content, paths or free text leaking into the audit trail. |
| `test_audit_sink_failure_refuses_and_does_not_extend_the_chain` | operations continuing without an audit trail. |
| `test_session_audit_covers_decisions_without_content` | leakage of document identity or request content into the connector audit. |
| `test_client_rejects_a_forged_connector_proof` | impersonation of the connector by a process that does not know the per-run key. |
| `test_client_bounds_the_parameters_the_proof_does_not_authenticate` | defence in depth - a connector that HOLDS the key (buggy or compromised) signs hostile parameters; the client's bounds are the second line. |
| `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound` | message substitution - an in-path peer changing negotiated hello_ack parameters without the key. |
| `test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses` | response injection / substitution (answer for another request, replayed answer, wrong seq echo). |
| `test_sanitiser_strips_control_bidi_and_zero_width_and_truncates` | prompt-injection / spoofing through hidden or reordering characters in drawing text. |
| `test_fuzz_canonical_roundtrip_and_key_order_independence` | parser/encoder ambiguity (two encodings of one meaning, lossy roundtrip). |
| `test_fuzz_decoder_never_raises_never_over_buffers_and_is_chunking_invariant` | crashes or unbounded memory on arbitrary bytes; results depending on how TCP-like chunks are cut. |
| `test_fuzz_mutated_authenticated_requests_never_execute_without_passing_the_schema` | any byte-level corruption of a request reaching a handler or crashing the session. |
| `test_fuzz_message_sequences_keep_the_session_invariants` | state-machine confusion by hostile message orderings. |
| `test_fuzz_unauthenticated_sessions_never_start_a_handler` | any pre-authentication byte sequence reaching the request path. |
| `test_fuzz_audit_single_mutation_is_always_detected` | any single-character change of any audit line going unnoticed. |
| `test_fuzz_validator_only_ever_raises_protocol_errors` | unexpected exception types (crash/DoS) from hostile JSON shapes reaching the schema layer. |
| `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs` | ANY change of any negotiated handshake parameter going unnoticed (the defect the amendment closes). |
| `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated` | in-transit modification of hello or hello_ack (any member changed, removed or added). |
| `test_nt01_to_nt11_targeted_in_transit_changes_are_detected` | substitution of a single negotiated parameter (version list, class, identity, ids, nonces, ceiling, limits, capabilities, build). |
| `test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted` | relying on the client's own sanity bounds instead of the cryptographic binding. |
| `test_nt18_a_naive_client_cannot_be_authenticated_to_the_connector_after_a_hello_rewrite` | in-path rewrite of hello towards the connector while the client (e.g. a buggy one) skips the proof_s check. |
| `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected` | reflection, label/role confusion, pid-order confusion, replay of the withdrawn construction. |
| `test_nt16_downgrade_to_the_withdrawn_version_has_no_path` | forcing both sides back to the unbound version-1 handshake. |
| `test_nt20_a_forged_auth_ok_never_makes_the_client_ready` | an in-path peer fabricating the connector's confirmation (so the client trusts an endpoint that never accepted its proof). |
| `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object` | needless fragility - equivalent encodings must not break the handshake (and must not change the transcript). |
| `test_nt22_a_non_conformant_canonical_writer_fails_closed` | cross-language canonicalisation drift (e.g. an encoder that escapes '+') - must fail closed, never weaken the proof. |
| `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison` | malformed, truncated, padded or non-canonical proof encodings reaching the comparison. |
| `test_nt25_proof_comparison_is_constant_time_by_construction` | timing oracle on proof comparison (static check; timing itself is NOT measured here - register item OE-2). |
| `test_nt19_a_recorded_amended_handshake_cannot_be_replayed` | replay of a captured complete version-2 handshake (fresh nonces change the transcript). |
| `test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one` | session splicing (valid proof, other session id). |
| `test_nt26_the_key_is_used_with_four_distinct_labels_only` | domain separation erosion (a label reused or shortened); the mutation-sensitivity run itself is recorded in the G1A.1 report. |
| `test_tv06_the_production_client_emits_the_client_stream_and_accepts_the_table_built_connector_stream` | drift of the key schedule, the frame format, the counters or the stream digests between the specification and the model. The connector frames are built from the table (its placeholder audit heads cannot be emitted by a real connector). |
| `test_tv07_counter_encoding_boundary` | counter-encoding drift (width, endianness) or a tag that exists beyond 2^32 - 1. |
| `test_tv08_length_encoding_boundary` | length-encoding drift (width, endianness) at the byte boundaries of N. |
| `test_fm04_fm05_zero_length_is_decided_from_the_header_and_one_byte_is_not_json` | a zero-length frame used to desynchronise or to hold the connection open. |
| `test_fm08_a_configured_cap_above_the_hard_ceiling_is_clamped` | a configuration or negotiation value above the hard ceiling widening the allocation bound. |
| `test_fm09_a_tag_that_is_missing_short_or_wrong` | truncating or altering the tag so that the payload is accepted unauthenticated. |
| `test_fm11_an_untagged_frame_in_tagged_traffic_never_authenticates` | stripping tags after the latch so that the connector accepts what an in-path party wrote. |
| `test_fm13_worst_case_handshake_frames_fit_far_below_the_handshake_cap` | a handshake cap that is too small for legal messages or needlessly large (allocation before authentication). |
| `test_ct01_ct02_ct03_swapped_skipped_replayed_and_forged_frames_all_fail_with_one_mac_each` | reordering, dropping or replaying authenticated frames inside one session; a receiver that searches counters. |
| `test_ct04_counters_are_per_direction_and_unrelated_to_seq` | confusing the transport counter with the message sequence number. |
| `test_ct05_the_sender_switches_to_shutdown_limit_at_the_reserved_counter` | counter exhaustion (nonce reuse is impossible, so the session must end rather than wrap). |
| `test_ct05b_an_authenticated_frame_other_than_shutdown_at_the_reserved_counter_is_fatal` | a peer that keeps using a counter that must be reserved. |
| `test_ct05c_the_client_answers_a_ping_with_shutdown_limit_at_the_reserved_counter` | the client's automatic pong taking the reserved counter, which the peer must treat as fatal (author's finding A-02 of PF-06 review 001). |
| `test_the_unauthenticated_audit_head_of_auth_ok_is_never_an_anchor` | a party in the path replacing `auth_ok.audit_head` without holding K, so that the client anchors a false head (finding R-01 of PF-06 review 001). |
| `test_ct06_a_connector_at_the_reserved_counter_sends_shutdown_limit_instead_of_its_answer` | the connector wrapping or reusing a counter, or silently dropping an answer. |
| `test_ct07_nothing_may_follow_the_reserved_counter` | continuing a direction after its last counter. |
| `test_ct08_ct09_frames_of_another_session_and_reflected_frames_never_verify` | replay across sessions with the same K; reflecting a direction's own frames back at it. |
| `test_st04_auth_and_the_first_tagged_frame_in_one_write_give_one_outcome_for_every_split` | a verdict that depends on where the transport happened to cut the stream at the moment of the mode switch. |
| `test_st03_a_tagged_frame_where_a_handshake_frame_is_expected_is_refused` | skipping the handshake by presenting tagged traffic first. |
| `test_st05_handshake_messages_after_the_latch_are_fatal` | re-negotiation or a second handshake inside an established session. |
| `test_st07_st08_st11_an_injected_error_a_rewritten_ack_or_a_forged_auth_ok_never_establishes_and_triggers_no_retry` | downgrade or parameter change through an injected handshake response; fallback to a weaker mode. |
| `test_st09_st10_the_latch_is_one_way_and_no_code_path_clears_it` | a message, header, capability, version list or error that switches tagging off, defers it or chooses a no-MAC mode. |
| `test_ky01_the_key_sanity_filter_refuses_constant_and_malformed_keys` | a degenerate, short or constant key being used (a defect or an attack, probability 2^-248 for a correct generator). |
| `test_ky02_every_enable_generates_a_fresh_key_and_a_failing_generator_fails_closed` | key reuse across enables, a derived or predictable key, a silent fallback when the CSPRNG fails. |
| `test_ky03_k_is_used_only_for_the_four_computations_of_the_usage_register` | K used to MAC frames directly, as a cache/cursor key, or by another protocol; session keys that reveal K. |
| `test_sd16_the_audit_trail_never_contains_keys_tags_payloads_proofs_or_transcripts` | secrets or content reaching the audit chain through the new session and shutdown events. |
| `test_o5_a_shutdown_with_a_reason_that_is_not_allowed_is_not_a_fin_and_never_raises` | an exception (crash) or a premature end of the session through a malformed shutdown; a client claiming a connector-only reason. |
| `test_s8_an_invalid_shutdown_schema_is_never_a_fin` | ending a session with a message that does not fit the exact FIN schema. |
| `test_n8_a_valid_shutdown_has_exactly_the_documented_members_for_each_sender` | sender-role confusion (a client claiming `disabled`) or a FIN with extra members. |
| `test_e_frame_auth_is_a_fatal_audit_only_code` | an error frame that gives an oracle about why a frame failed authentication. |
| `test_sd01_a_client_initiated_shutdown_ends_both_directions_gracefully` | a session that can only be ended by killing the transport (undetectable truncation). |
| `test_sd02_a_connector_initiated_shutdown_ends_both_directions_gracefully` | the kill switch (disable) leaving the client waiting or guessing. |
| `test_sd03_simultaneous_shutdown_has_no_tie_break_and_no_role_asymmetry` | two FINs crossing in flight being misread as a violation. |
| `test_sd04_sd05_sd06_a_frame_or_any_byte_after_a_fin_is_fatal_and_judged_before_replying` | smuggling traffic behind the end of a direction; replying before the stream is judged. |
| `test_sd04b_a_half_closed_connector_still_answers_its_request_in_flight_and_then_finishes` | a request left unanswered (or a stuck grace period) because the client announced its end. |
| `test_sd08_a_local_shutdown_answers_the_request_in_flight_before_the_fin` | a request that the connector admitted and then never answered. |
| `test_sd09_a_request_that_crosses_the_connectors_shutdown_is_never_executed` | executing a request after the connector announced its end (outcome-unknown for the client). |
| `test_sd10_every_end_without_both_fins_is_an_audited_abrupt_end` | truncation (EOF, stall, crash) being indistinguishable from a graceful end. |
| `test_sd11_sd12_nothing_is_sent_after_our_fin_and_a_failed_write_never_reuses_a_counter` | a frame after the end of a direction; counter reuse after a short or failed write (tag-nonce reuse). |
| `test_sd14_sd15_outcomes_are_set_once_and_never_change` | an answered request being re-labelled by a later failure, or an unknown outcome being reported as success. |
| `test_s16_the_connector_takes_a_shutdown_as_a_fin_only_with_the_next_seq_and_a_new_id` | an out-of-order or replayed shutdown ending a session; the session machine and the stream receiver being read as one thing. |
| `test_sd_x_every_interleaving_of_shutdown_and_traffic_ends_gracefully_with_consistent_outcomes` | an ordering of concurrent shutdown, requests and answers that loses a request, executes one after a FIN, or hangs. |
| `test_io01_io03_the_verdict_never_depends_on_how_the_stream_was_chunked` | parser-state or timing differences between a whole read and a byte-by-byte read. |
| `test_mt_d1_attack_table_nothing_out_of_place_is_ever_accepted_and_no_stream_ends_gracefully` | any alteration, reordering, replay, forgery, drop, duplication or truncation of an authenticated stream, in either direction, being accepted. |
| `test_io02_mac_before_parse_the_parser_only_ever_sees_authenticated_payloads` | attacker-controlled bytes reaching the JSON parser (or a second MAC computation per frame). |
| `test_io04_io05_partial_writes_deliver_identical_bytes_and_a_write_failure_at_any_offset_ends_the_sender` | a short or failed write corrupting the stream, or a counter being reused after a failure. |
| `test_io06_the_allocation_bound_holds_for_refused_and_for_maximal_frames` | memory exhaustion before authentication through a hostile length. |
| `test_io07_io08_the_frame_timer_covers_the_whole_frame_including_the_tag` | a peer that sends everything but the last byte of the tag and then stalls (slow-loris on an established session). |
| `test_io09_every_authenticator_comparison_is_constant_time_by_construction` | a timing oracle on the frame tag or the proofs (the timing itself is NOT measured here - register item OE-2). |
| `test_io10_parser_state_there_is_no_resynchronisation_and_no_residue` | garbage between valid frames being skipped so that later frames are accepted out of context. |
| `test_ip_p1_two_receivers_agree_with_the_sealed_ip01_reference_on_all_272_cases` | the production model drifting from the sealed reference verdicts (272 cases: valid conversations, 223 attacks, framing/JSON/limit, shutdown-schema, after-FIN, reserved-counter, truncations). |
| `test_every_test_states_its_requirement_and_the_threat_it_addresses` | tests without a stated purpose. |
| `test_all_protocol_tests_pt01_to_pt35_and_limits_are_covered` | a protocol requirement with no test. |
| `test_the_evidence_matrix_in_the_report_matches_the_tests` | a report that drifts from the code it describes. |
| `test_protocol_library_is_isolated_from_the_server_registry_and_flags` | protocol code reachable from unrelated server code. |
| `test_protocol_package_contains_no_transport_or_cad_access_code` | scope creep into transport/IPC code. |
<!-- THREATS:END -->
