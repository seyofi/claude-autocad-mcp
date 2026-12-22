# PMA R2 — decision sheet 01 (specification questions found by IP-01 run 1 and the probe design)

**Status: for the owner's decision. Nothing here changes Annex N, the sealed packages, the references or any code.** Annex N and the vectors stay exactly as sealed until you decide; an amendment would be a separate, documented change (an "R3" text), and **G1A.2 stays unauthorised**.
Evidence: [IP-01 comparison report](audit/pma_r2_evidence/ip01_comparison/result/IP01_COMPARISON_REPORT.md), [addendum 001](audit/pma_r2_evidence/ip01_comparison/IP01_COMPARISON_ADDENDUM_001.md), [seal record 002 (probe design)](audit/pma_r2_evidence/ip01_seal_002/IP01_SEAL_RECORD_002.md).

## 1. State in one paragraph

IP-01 run 1: the sealed reference and the qualified-independent submission agree on every value and all 272 cases (independence qualified, not blind). Run 2 (fresh context) is **deferred by the owner and parked** (attempt A-1 was aborted by the implementer for contamination; it does not count). The comparison also showed that the 272 cases do not exercise the ambiguous
clauses; those are the questions below. Questions 1–6 need an owner decision on the TEXT; items 7–8 need none (the text is already clear and the model is wrong).

## 2. Decisions (my recommendation first; the sheet is built so that one reply can approve all of it)

| # | Question (clause) | Options | **Recommendation** and why | Effect |
|---|-------------------|---------|----------------------------|--------|
| 1 (O-1) | Must a receiver reject authenticated JSON that is valid but not canonically encoded? (N-7 step 5) | A: no — accept any valid strict JSON · B: yes — re-encode and compare | **A.** The tag already authenticates the exact bytes, so canonical form adds no security at the receiver; it matters only where bytes are hashed (T, audit, payload hash). The base specification already accepts benign re-encodings of the handshake (NT-21). B would add cross-language fragility (the default .NET encoder escapes `+`). Add one sentence to N-7 step 5. | none on the model; the canonical probes keep their BASE result |
| 2 (O-2) | What is "UUID version 4 text"? (N-8 valid shutdown, S-8) | A: exactly lower-case, hyphenated 8-4-4-4-12, version nibble 4, variant nibble 8/9/a/b · B: anything a UUID parser accepts as v4 (upper case, braces, no hyphens, `urn:uuid:`) | **A.** One spelling means one byte string per id, which is what a wire protocol wants and what both implementations already do. State the pattern in Annex N. | none on the model |
| 3 (O-3) | The clamp of `cap` is in prose only | — | **Editorial:** write `cap = min(cap, 4194304)` as the first line of the N-8 pseudo-code. | none |
| 4 (O-4) | Floats in an authenticated payload: accept or reject? (N-1 "no floats", N-7 step 5) | A: accept (the reference today) · B: reject, `E_BAD_JSON` (the submission) | **B.** No legitimate message contains a float (control fields are integers; geometry travels as fixed-point strings), and rejecting removes a cross-language ambiguity (`1e3` vs `1000.0`). Cost: a peer that sends one ends the session — acceptable for a protocol violation. State it in N-7 step 5. | the reference changes (G1A.2); the float probes' expected result becomes the alternative reading |
| 5 (gap c) | Upper bound for `seq` | A: none (today) · B: 2^31 − 1 as in the base message schema | **B** (consistency with the base schema, one bound everywhere). State it in N-8. | the two large-`seq` probes flip to the alternative reading |
| 6 (gaps b, d, e) | (b) decoder limits not restated; (d) is `3.0` an integer for `v`; (e) the stream digest of the frame task is defined only in the instructions | — | **(b)** restate the base limits L-06…L-11 in N-7 step 5 and say which of them are fatal in the stream receiver (illegal or duplicate key, invalid UTF-8, NaN/Infinity, non-object top level → `E_BAD_JSON`; depth/length limits → `E_SCHEMA`, non-fatal, outside the receiver); **(d)** `v` must be the JSON integer token `3` (`3.0` is already a float, rejected by 4B); **(e)** define the stream digest in N-6/N-8 (SHA-256 of the concatenated frames in order). | the key-charset probes flip to the alternative reading |
| 7 (O-5) | A shutdown-typed message with a non-string `reason` (list, object, number, null, boolean) | — | **No decision needed:** the text already says a reason outside the allowed set is not a valid shutdown. The reference and the submission both crash (`TypeError`); fix the model in G1A.2 and add cases. | model + tests (G1A.2) |
| 8 (O-9) | At the reserved counter the reference tests `type`, the text says "valid shutdown" | — | **No decision needed:** the text is clear; fix the model (G1A.2); two probes already expect `E_LIMIT`. | model + tests (G1A.2) |

## 3. What approving the recommendations triggers (all documentation until you authorise G1A.2)

1. Annex N **R3 text** (the changes of rows 1–6 only; no wire or key-schedule change, so the vectors TV-06…TV-09 and the 272 results are unchanged).
2. A new sealed probe package built from the amended text, in which every probe result is **determined** (no "reading" left), with a new package id — this is the second run's natural form: a fresh context should then reproduce the determined results, which tests that the amended text is unambiguous. It is run when you choose, as before, with the clean handoff, the canary and the pre-registered tool.
3. The traceability matrix for G1A.2 gains the rows of items 7–8 and the probes.
4. PF-01 criterion PF-3 (IP-01 passed) is judged on the amended text: IP-01 on the parts whose verdicts changed (rows 4, 5, 6) is required before the freeze (R2 §11).

## 4. What each answer does

* **"Approve all recommendations"** → I produce the R3 text and the new sealed package (docs only) and update the plan; run 2 is then scheduled on the amended text.
* **"Approve with changes"** → say which rows; same output.
* **"Leave the text as it is"** → the ambiguities stay recorded as known specification gaps (PF-4 requires the interpretations to be confirmed or written down before the freeze); run 2 could still be run on the current text, as sealed.

None of these authorises G1A.2, G1B, a transport, .NET, AutoCAD, DWG/DXF or a merge into `main`.
