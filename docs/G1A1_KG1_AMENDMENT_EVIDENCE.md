# G1A.1 — KG-1 amendment implemented in the Python reference model (evidence report)

> **HISTORICAL (state of G1A.1, protocol `CCB-IPC/2`).** G1A.2 superseded it with `CCB-IPC/3` (per-message authentication); the living matrix and the current evidence are in [G1A2_PMA_EVIDENCE.md](G1A2_PMA_EVIDENCE.md). The traceability block below is a snapshot of the G1A.1 tests and is no longer regenerated; the values quoted here (labels `CCB2-*`, `T = ed78a2ea…`) are the **withdrawn** version-2 values.

**Authorisation:** owner decisions of 2026-12-01: "Accept D1–D4, authorize G1A.1" (D1 canonical-JSON transcript; D2 `CCB-IPC/2`, v1 withdrawn, no fallback; D3 key confirmation included; D4 per-message authentication stays a **separate mandatory amendment** before any PROPOSE/COMMIT design; D5 = this step; D6 = scratch evidence stays archived). **Branch:** `feature/g1a1-kg1-transcript-binding`, created from the accepted proposal commit `ad18f8d086d37f597b12138286b5b83747e3ea48` (which sits on the accepted G1A commit `fdfbca1`). `main` is **not** modified and nothing is merged.
Related: [amendment proposal](G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md) · [amended specification](AUTOCAD_CONNECTOR_PROTOCOL.md) · [G1A report (historical, state at `fdfbca1`)](G1A_PROTOCOL_CONFORMANCE.md).

> **Scope held.** Python only; fake in-memory peer; **no** .NET, Windows named pipe, socket, file persistence, AutoCAD, PROPOSE/COMMIT, MCP tool, listener, dependency or permission. The MCP server, registry (`cad_health_check` only), capability flags (all `False`), Claude configuration and existing runtime are untouched. **No new import was needed**, so the seven-module allowance is exactly as accepted: scoped to `ipc_protocol`, `tests/test_security.py` unchanged since the proposal commit, and its regression test ("protocol import allowance is narrow", in `tests/test_security.py`) still passes.

## 1. Acceptance checklist

| Item | Result | Evidence |
|------|--------|----------|
| Specification amended without silent change | **DONE** | `AUTOCAD_CONNECTOR_PROTOCOL.md` is now `CCB-IPC/2` (§1, §2, §3.1, §3.2 transcript, §4, §5, §10, §12 TV-01/TV-03/TV-03c/TV-03m, §13, new §13.1 NT-01…26); architecture AD-08/AD-09 and the threat model's pipe name updated; the amendment record is the proposal document |
| Model implements the amendment | **DONE** | `handshake.py` (transcript, proofs, key confirmation, version 2 only), `framing.py` (magic `CCB2`), `messages.py` (`v` = 2, `ok_proof` in `auth_ok`), `session.py`, `client.py` |
| TV-03 regenerated; vectors reproduced | **PASS** | `T = ed78a2ea…db3c`, `proof_s = BJJkynDp…Vm7Q`, `proof_c = TUPchqWE…HEjAM`, `ok_proof = IUxdY5Kt…eiQ`; reproduced by the library test, **independently by the documentation test with a stdlib-only reference**, and (proposal evidence) by a second implementation in Node.js/OpenSSL |
| Negative tests prove any negotiated-parameter change invalidates the proofs | **PASS** | NT-01…NT-26 (`tests/test_protocol_amendment.py`): 55/55 mutations change `T` and all proofs and are refused end to end; the withdrawn v1 construction detected only 11/55 (the KG-1 defect, now a regression measurement) |
| Backward-incompatible change explicit | **DONE** | magic `CCB1`→`CCB2`, `v`=2, endpoint prefix `ccb-v2-`, v1 withdrawn; NT-16 proves there is no downgrade path |
| All protocol tests pass; existing tests green | **PASS** | 379 collected = 323 (accepted G1A state) + 56 new; see §6 |
| No capability flag change; no new MCP tool; no AutoCAD/drawing access | **PASS** | `git diff ad18f8d` touches none of `server.py`, `config.py`, `tools/*`, `tests/test_security.py`, `.claude/*`, scripts, locks; the isolation test asserts registry and flags in a clean interpreter; 0 AutoCAD processes |

## 2. What changed relative to the accepted proposal commit

* **Library (`src/claude_cad_bridge/ipc_protocol/`, 5 files):** `handshake.py` (new `transcript_hash`, `proof_s`, `proof_c` binding `proof_s`, `ok_proof`; labels `CCB2-*`; `SUPPORTED_VERSIONS = (2,)`; discovery check `"v":2` and `ccb-v2-`), `framing.py` (magic), `messages.py` (`v` constants, `auth_ok.ok_proof` required), `session.py` (connector keeps the validated `hello`, builds `hello_ack` without `proof_s`, hashes both, signs, verifies `proof_c`, returns `ok_proof`), `client.py` (keeps the `hello` it sent, hashes it with the received `hello_ack` minus `proof_s`, verifies `proof_s` **before** its own bounds, verifies `ok_proof` before `READY`).
* **Tests:** new `tests/test_protocol_amendment.py` (55 cases); updated `protocol_support.py`, `test_protocol_conformance.py`, `test_protocol_properties.py`, `test_protocol_traceability.py` (NT/AM tags, living matrix moved here) and `test_docs_consistency.py` (vectors recomputed for version 2, independent of the library). The old "known gap" test now asserts the **closure** (renamed `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`); the client-bounds tests re-sign tampered parameters with the key to model a buggy or compromised connector.
* **Evidence:** `docs/audit/g1a1_evidence/` (mutation harness and its outputs). **Documents:** the amended specification, architecture/threat-model one-liners, this report, a historical banner on the G1A report, status line on the proposal.

## 3. Results

| Measure | Result |
|---------|--------|
| KG-1, the 55 single-parameter mutations of `hello`/`hello_ack` | amended proofs: **55/55 detected**; withdrawn proofs: 11/55 (digest of the 55-row table `355ec18e…3daf` reproduced by the test) |
| End-to-end tampering (real client and connector state machines, one object altered in transit) | every one of the 55 + the two `proof_s` mutations refused; neither side reaches `READY`; no handler starts |
| Mutation sensitivity of the tests (NT-26) | **42 injected defects, 42 killed**; with the exact-vector tests deselected the 12 amendment-specific defects are still **12/12 killed** by the behaviour/NT tests alone (`docs/audit/g1a1_evidence/mutation_results*.txt`) |
| Test growth | 323 → **379** passed |

Mutation-run history (disclosed): the first run with the vector tests deselected left **N09 (key-confirmation proof omits the transcript)** alive — both sides stayed consistent, so only the exact vector TV-03c noticed it. I added the NT-20 variant "right `proof_s`/`proof_c`, confirmation over another transcript" and it is now killed without the vector. Mutant N11 (plain `==` for the proof comparison) is killed only by the **static** constant-time check NT-25; actual timing is still **not measured**.

## 4. Property status after G1A.1

| Status | Properties |
|--------|-----------|
| **TESTED** (fake peer, deterministic) | everything listed in the G1A report, **plus**: transcript binding of every `hello`/`hello_ack` member (present and, by construction, future ones); role/domain/pid-order separation; `proof_c` bound to `proof_s`; key confirmation; version-1 withdrawal and magic refusal; benign re-encoding accepted; a non-conformant canonical writer fails closed; malformed proofs refused before comparison; replay of a recorded v2 handshake |
| **MODELLED** | unchanged (peer identity, second-connection refusal, enable/disable, target gate, stale discovery file) |
| **INFERRED** | constant-time comparison (static check only); injectivity of the encoding (argued from the closed schemas and SHA-256, not proven mechanically); cross-language agreement beyond Python+Node (the proposal evidence shows Node agreeing on the proposed vectors; **.NET not yet**) |
| **UNVERIFIED / NOT TESTABLE here** | Windows named-pipe security; real peer identity; AutoCAD threading and locks; real I/O and clocks; audit persistence and permissions; the approval protocol; **per-message authentication after the handshake (does not exist — D4)**; any .NET implementation |

## 5. Interpretations

C1–C12 (G1A) are unchanged and remain **provisional** model interpretations (owner decision 3). Interpretations added by G1A.1, also provisional: (I-1) the client verifies `proof_s` **before** consulting its own bounds, so a tampered parameter yields `E_AUTH` (the `id`, version and pid checks that precede it keep their own codes, which the NT matrix allows); (I-2) a `hello.v` list may contain `1` but `1` can never be selected; (I-3) `ok_proof` is required in `auth_ok`; (I-4) discovery record `"v":2` and endpoint `ccb-v2-<16 hex>`; (I-5) the transcript is over the **validated object**, so benign re-encodings are accepted (NT-21). The outstanding measurement and cross-implementation register (OE-1 … OE-11) in the proposal stays open; OE-1 is **partially advanced** (Python and Node agree), the rest unchanged.

## 6. Test results

`pytest` (PowerShell, project venv): **379 passed** (323 accepted-state tests + 56 new: 55 in `test_protocol_amendment.py`, 1 added property case). Protocol tests: conformance 77 · properties 48 · amendment 55 · traceability 5 = 185 cases. Reproduce:
```powershell
cd D:\Claude-CAD-Bridge
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe docs\audit\g1a1_evidence\mutation_check.py              # 42 mutants (full tests)
.\.venv\Scripts\python.exe docs\audit\g1a1_evidence\mutation_check.py --no-vectors N01 N02 N03 N04 N05 N06 N07 N08 N09 N12 N14 N15
```

## 7. Red Team review of the implemented amendment

| ID | Attack explored | Evidence | Result / residual |
|----|-----------------|----------|-------------------|
| RT-A1 | Parameter substitution (the former KG-1): any `hello`/`hello_ack` member changed, removed, added or reordered | NT-01…12, 55/55, end-to-end | **Closed in the model.** Unproven for any other implementation until OE-1 is complete |
| RT-A2 | Version downgrade to the withdrawn unbound handshake (offer `[1]`, `v=1` in the ack, magic `CCB1`, v1 proofs) | NT-15, NT-16, PT-02, PT-11 | **Closed** while no implementation accepts version 1 — mutant N10 shows the tests catch re-introducing it |
| RT-A3 | Replay of a recorded v2 handshake (same connector and restarted connector) | NT-19, PT-18 | Closed (fresh nonces change `T`) |
| RT-A4 | Reflection and role/domain confusion (label, pid order, missing `proof_s`, confirmation label) | NT-13/14 | Closed; mutants N05–N09 killed |
| RT-A5 | Forged or substituted confirmation (`auth_ok`) | NT-20 (5 variants) | Closed; the client enters `READY` only with a valid `ok_proof` |
| RT-A6 | Canonicalisation drift between implementations (escaped `+`) | NT-22 | Fails **closed**; whether real .NET code will match is **unverified** (OE-1) |
| RT-A7 | Malformed proofs (length, alphabet, non-canonical base64url) | NT-24 | Refused before any comparison |
| RT-A8 | Timing oracle on the comparison | NT-25 (static) | **Not measured** (OE-2); the primitive is `hmac.compare_digest` |
| RT-A9 | **No authentication of messages after the handshake** | not addressed by design | **OPEN (D4):** an in-path peer that relays a genuine handshake can still alter or forge later messages; mandatory separate amendment (session key derived from `T`, `proof_s`, `proof_c`; per-frame MAC with counters) before any PROPOSE/COMMIT |
| RT-A10 | Holder of `K` (same user, N-5) | out of scope | unchanged: the amendment gives no protection against a party that can read `K` |
| RT-A11 | Handshake flood / pre-auth CPU | unchanged | single connection, 5 s handshake timeout, silent close; load not measured (OE-3) |
| RT-A12 | Own implementation defects | mutation harness | one survivor found and fixed (N09); old tests encoding v1 assumptions were updated, not deleted (list in §2) |

## 8. Remaining risks and open items

(1) RT-A9 per-message authentication (D4, mandatory before PROPOSE/COMMIT). (2) OE-1…OE-11 (notably .NET cross-vector agreement, timing, load, real I/O, Windows pipe properties, AutoCAD behaviour). (3) C1–C12 and I-1…I-5 remain provisional until confirmed across implementations. (4) The host prompt question (P-1/RS-07), the cloud-disclosure decision RS-06 and any real-drawing access remain **not approved**. **G1B, .NET, named pipes and G2 are not authorised.**

## 9. Working tree and commit

Branch `feature/g1a1-kg1-transcript-binding` (commit and tag listed in the final report and by `git log`); parent `ad18f8d`; `main` and `feature/g1a-protocol-conformance` unchanged. Files added: `tests/test_protocol_amendment.py`, this report, `docs/audit/g1a1_evidence/*`. Files changed: the five library files above, the four protocol test files and `tests/protocol_support.py`, `tests/test_docs_consistency.py`, `docs/AUTOCAD_CONNECTOR_PROTOCOL.md`, `docs/AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md`, `docs/AUTOCAD_CONNECTOR_THREAT_MODEL.md`, `docs/G1A_PROTOCOL_CONFORMANCE.md` (banner and pointer only), `docs/G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md` (status), `README.md`, `CHANGELOG.md`.

## Appendix A — traceability matrix (generated from the tests' `Requirement:` tags; a test fails if it drifts)

<!-- MATRIX:BEGIN -->
| Requirement | Tests (functions in `tests/test_protocol_*.py`) |
|---|---|
| PT-01 | `test_pt01_tv01_ping_frame_and_pong_echo` |
| PT-02 | `test_pt02_bad_magic_closes_connection`, `test_pt02_magic_is_checked_as_soon_as_four_bytes_arrive` |
| PT-03 | `test_pt03_oversize_header_is_refused_before_any_body_is_buffered`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| PT-04 | `test_pt04_stalled_body_times_out_on_the_virtual_clock` |
| PT-05 | `test_pt05_header_trickle_is_closed_within_five_seconds` |
| PT-06 | `test_pt06_invalid_utf8_bom_and_lone_surrogates` |
| PT-07 | `test_pt07_duplicate_and_illegal_keys` |
| PT-08 | `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers`, `test_pt08_top_level_must_be_an_object_and_the_session_stays_open` |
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
| NT-20 | `test_nt20_a_forged_auth_ok_never_makes_the_client_ready` |
| NT-21 | `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object` |
| NT-22 | `test_nt22_a_non_conformant_canonical_writer_fails_closed` |
| NT-23 | `test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one`, `test_pt12_right_proof_with_foreign_session_id_is_refused` |
| NT-24 | `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison` |
| NT-25 | `test_nt25_proof_comparison_is_constant_time_by_construction` |
| NT-26 | `test_nt26_the_key_is_used_with_four_distinct_labels_only` |
| AM-1 | `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`, `test_nt01_to_nt11_targeted_in_transit_changes_are_detected`, `test_nt12_every_mutation_is_refused_end_to_end_and_no_session_is_authenticated`, `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs`, `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt18_a_naive_client_cannot_be_authenticated_to_the_connector_after_a_hello_rewrite`, `test_nt26_the_key_is_used_with_four_distinct_labels_only`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-2 | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-3 | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
| AM-4 | `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison` |
| AM-5 | `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| AM-6 | `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object`, `test_nt22_a_non_conformant_canonical_writer_fails_closed` |
| L-01 | `test_pt01_tv01_ping_frame_and_pong_echo`, `test_pt02_bad_magic_closes_connection`, `test_pt02_magic_is_checked_as_soon_as_four_bytes_arrive` |
| L-02 | `test_fuzz_decoder_never_raises_never_over_buffers_and_is_chunking_invariant`, `test_pt03_oversize_header_is_refused_before_any_body_is_buffered`, `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` |
| L-03 | `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` |
| L-04 | `test_pt04_stalled_body_times_out_on_the_virtual_clock`, `test_pt05_header_trickle_is_closed_within_five_seconds` |
| L-05 | `test_l05_handshake_must_complete_within_five_seconds` |
| L-06 | `test_pt09_depth_string_and_array_limits_are_exact` |
| L-07 | `test_pt09_depth_string_and_array_limits_are_exact` |
| L-08 | `test_pt09_depth_string_and_array_limits_are_exact` |
| L-09 | `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt07_duplicate_and_illegal_keys` |
| L-10 | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` |
| L-11 | `test_pt06_invalid_utf8_bom_and_lone_surrogates` |
| L-12 | `test_pt26_heartbeat_loss_closes_and_aborts_work` |
| TV-01 | `test_pt01_tv01_ping_frame_and_pong_echo` |
| TV-02 | `test_fuzz_canonical_roundtrip_and_key_order_independence`, `test_pt33_tv02_canonicalisation_and_hash_vectors` |
| TV-03 | `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs`, `test_nt21_a_benign_re_encoding_of_hello_is_accepted_because_the_transcript_is_over_the_validated_object`, `test_pt13_reflected_connector_proof_is_not_accepted`, `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` |
| TV-04 | `test_pt33_tv02_canonicalisation_and_hash_vectors`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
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
| AC-42 | `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it` |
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
| CTL-19 | `test_audit_records_are_metadata_only`, `test_audit_tamper_detection_pinpoints_the_first_bad_record`, `test_fuzz_audit_single_mutation_is_always_detected`, `test_pt31_audit_failure_refuses_the_operation_before_execution`, `test_session_audit_covers_decisions_without_content`, `test_tv04_chain_vectors_and_a_clean_chain_verifies` |
| CTL-20 | `test_tail_truncation_needs_a_seal_or_an_anchor_and_cross_anchoring_detects_it` |
| CTL-30 | `test_connector_disable_notifies_the_client_and_closes` |
| KG-1 | `test_client_bounds_the_parameters_the_proof_does_not_authenticate`, `test_kg1_closed_changed_negotiated_parameters_fail_the_proof_before_any_bound`, `test_nt06_the_proof_fails_before_any_client_side_bound_is_consulted`, `test_nt12_every_parameter_mutation_changes_the_transcript_and_all_proofs` |
| E_AUDIT_UNAVAILABLE | `test_audit_sink_failure_refuses_and_does_not_extend_the_chain`, `test_pt31_audit_failure_refuses_the_operation_before_execution` |
| E_AUTH | `test_client_rejects_a_forged_connector_proof`, `test_nt13_nt14_nt15_role_domain_pid_and_version_confusion_are_rejected`, `test_nt19_a_recorded_amended_handshake_cannot_be_replayed`, `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_nt22_a_non_conformant_canonical_writer_fails_closed`, `test_nt23_the_session_id_in_auth_must_match_the_acknowledged_one`, `test_nt25_proof_comparison_is_constant_time_by_construction`, `test_pt12_right_proof_with_foreign_session_id_is_refused`, `test_pt12_wrong_proofs_throttle_and_lock_authentication`, `test_pt13_reflected_connector_proof_is_not_accepted`, `test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication`, `test_pt18_replaying_a_recorded_session_is_useless` |
| E_AUTH_THROTTLED | `test_pt12_wrong_proofs_throttle_and_lock_authentication` |
| E_BAD_FRAME | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt02_bad_magic_closes_connection`, `test_pt04_stalled_body_times_out_on_the_virtual_clock` |
| E_BAD_JSON | `test_pt06_invalid_utf8_bom_and_lone_surrogates`, `test_pt07_duplicate_and_illegal_keys`, `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` |
| E_BUSY | `test_pt23_only_one_request_in_flight_and_control_messages_still_work` |
| E_BUSY_CLIENT | `test_pt22_second_connection_model_and_enable_state` |
| E_CANCELLED | `test_pt25_cancel_aborts_the_running_request_only` |
| E_CLASS_FORBIDDEN | `test_pt19_class_ceiling_and_reserved_message_types` |
| E_CLASS_MISMATCH | `test_pt20_declared_class_must_match_the_connector_table` |
| E_CLIENT_REJECTED | `test_pt32_peer_identity_checks_are_modelled_as_heuristics` |
| E_CONNECTOR_DISABLED | `test_pt22_second_connection_model_and_enable_state` |
| E_CONNECTOR_UNAVAILABLE | `test_pt28_stale_discovery_record_and_backoff_schedule` |
| E_DOC_CHANGED | `test_pt30_truncation_cursor_binding_and_response_cap` |
| E_DOC_CLOSED | `test_tool_level_errors_are_passed_through_with_fixed_text` |
| E_DOC_NOT_FOUND | `test_tool_level_errors_are_passed_through_with_fixed_text` |
| E_FRAME_TOO_LARGE | `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` |
| E_INTERNAL | `test_pt34_errors_have_fixed_text_echo_only_valid_ids_and_leak_nothing` |
| E_LIMIT | `test_pt30_truncation_cursor_binding_and_response_cap`, `test_replay_set_is_bounded` |
| E_PIPE_SQUATTED | `test_pt29_named_pipe_squatting_is_not_testable_with_a_fake_peer` |
| E_REPLAY | `test_pt16_duplicate_request_id_is_not_executed_twice` |
| E_SCHEMA | `test_booleans_floats_and_strings_are_never_accepted_as_integers`, `test_client_never_trusts_unsolicited_duplicated_or_mismatched_responses`, `test_nt20_a_forged_auth_ok_never_makes_the_client_ready`, `test_nt24_malformed_proofs_are_schema_errors_before_any_comparison`, `test_pt08_top_level_must_be_an_object_and_the_session_stays_open`, `test_pt09_depth_string_and_array_limits_are_exact`, `test_pt10_schema_violations_are_rejected_and_never_executed`, `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler` |
| E_SEQ | `test_pt17_sequence_gaps_and_regressions_are_fatal` |
| E_SHUTDOWN | `test_connector_disable_notifies_the_client_and_closes`, `test_idle_auto_disable_after_an_hour_without_requests` |
| E_TARGET_MISMATCH | `test_pt35_build_target_mismatch_refuses_enable` |
| E_TIMEOUT | `test_pt24_deadline_aborts_work_at_a_slice_boundary` |
| E_UNEXPECTED_MODIFICATION | `test_read_only_violation_latch_disables_the_connector` |
| E_UNKNOWN_TOOL | `test_pt21_unknown_and_lookalike_tool_names_never_reach_a_handler` |
| E_VERSION_UNSUPPORTED | `test_nt16_downgrade_to_the_withdrawn_version_has_no_path`, `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` |
<!-- MATRIX:END -->

## Appendix B — threat addressed by each test (generated)

<!-- THREATS:BEGIN -->
| Test | Threat addressed |
|---|---|
| `test_pt01_tv01_ping_frame_and_pong_echo` | frame-format ambiguity; correlation confusion. |
| `test_pt02_bad_magic_closes_connection` | protocol confusion / desynchronisation, injection of foreign protocols. |
| `test_pt02_magic_is_checked_as_soon_as_four_bytes_arrive` | waiting for a full header while a hostile peer trickles garbage. |
| `test_pt03_oversize_header_is_refused_before_any_body_is_buffered` | memory exhaustion via a hostile length prefix (4 GiB claim). |
| `test_pt03_payload_exactly_at_the_cap_is_accepted_one_byte_more_is_not` | off-by-one in the size limit. |
| `test_pt04_stalled_body_times_out_on_the_virtual_clock` | slow-loris holding the single connection slot. |
| `test_pt05_header_trickle_is_closed_within_five_seconds` | slow-loris on the 8-byte header (one byte per second). |
| `test_pt06_invalid_utf8_bom_and_lone_surrogates` | parser differentials through invalid encodings. |
| `test_pt07_duplicate_and_illegal_keys` | duplicate-key ambiguity (first-wins vs last-wins), key smuggling. |
| `test_pt08_nan_infinity_hex_trailing_data_and_oversized_integers` | non-finite numbers poisoning arithmetic; trailing-data and syntax-extension ambiguity. |
| `test_pt08_top_level_must_be_an_object_and_the_session_stays_open` | structural confusion; a schema error must not be a free denial of service. |
| `test_pt09_depth_string_and_array_limits_are_exact` | parser resource exhaustion by nesting, long strings, huge arrays. |
| `test_pt10_schema_violations_are_rejected_and_never_executed` | parameter smuggling (approved/confirmed/force), type confusion, look-alike ids. |
| `test_pt10_bad_sequence_fields_are_schema_errors_that_do_not_consume_a_number` | sequence confusion through bool/float/zero/negative/string seq values. |
| `test_pt11_version_negotiation_fails_closed_and_selects_the_highest_common` | protocol downgrade to the withdrawn unbound-proof version 1 / version confusion. |
| `test_pt12_wrong_proofs_throttle_and_lock_authentication` | online guessing of the handshake proof. |
| `test_pt12_right_proof_with_foreign_session_id_is_refused` | session splicing (proof of one session presented for another). |
| `test_pt13_reflected_connector_proof_is_not_accepted` | reflection / role confusion (the connector's own proof returned as the client's). |
| `test_pt14_nothing_but_hello_is_accepted_first_and_requests_need_authentication` | unauthenticated use of the request path; skipping the handshake. |
| `test_pt15_tv03_handshake_vectors_are_reproduced_end_to_end` | proof construction drift (labels, transcript members, pid order, key confirmation). |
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
| `test_connector_disable_notifies_the_client_and_closes` | kill switch must reach a connected client and stop the session. |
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
| `test_every_test_states_its_requirement_and_the_threat_it_addresses` | tests without a stated purpose. |
| `test_all_protocol_tests_pt01_to_pt35_and_limits_are_covered` | a protocol requirement with no test. |
| `test_the_evidence_matrix_in_the_report_matches_the_tests` | a report that drifts from the code it describes. |
| `test_protocol_library_is_isolated_from_the_server_registry_and_flags` | protocol code reachable from the live MCP server. |
| `test_protocol_package_contains_no_transport_or_cad_access_code` | scope creep into transport/IPC code. |
<!-- THREATS:END -->
