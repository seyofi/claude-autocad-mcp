# Per-message authentication amendment - scratch design evidence (NOT project code)

Supports `docs/G1A2_PER_MESSAGE_AUTH_AMENDMENT_PROPOSAL.md` (status: PROPOSED, design only, 2026-12-01). Reference computations and an attack
experiment used to produce and cross-check the proposed vectors. They are not imported by the MCP server, not collected by the test suite,
and not an implementation of the connector or of any transport. `pma_reference.py` imports the protocol library READ-ONLY (for the
"what does a version-2 receiver accept" comparison) and writes only its own folder.

| File | Bytes | SHA-256 (LF-normalised) |
|---|---|---|
| `pma_reference.py` | 13662 | `f3656847310b9ba719cd797a274c51936b572e0f383b959284a332946fc7755f` |
| `pma_crosscheck.js` | 4453 | `37e8766c220680a6f6b3b379825412caa1f47da6d8ddfae1518c679855527d9f` |
| `pma_out.json` | 5439 | `f8baf95933ffa9b9e1521293f02754db6e777e37b9b07908feaabf13731d242b` |
| `node_out.json` | 2640 | `e244409981a73e70516cdb1578a18cf0ad56b444d7a4f5c989fca4a8779295e5` |
| `pma_mutation_table.txt` | 9326 | `bb93f786c7738068bcc444c3c7cc244edd755392510ef33e45a82cdf328e432e` |

* `pma_reference.py` (Python, standard library + read-only import of the project library): proposed handshake labels, session-key derivation,
  frame tags, 110 stream-level attacks, reflection, cross-session, tail truncation, and the version-2 comparison. Output: `pma_out.json`;
  every mutation with its verdict: `pma_mutation_table.txt`.
* `pma_crosscheck.js` (Node.js, OpenSSL, its own serialiser): recomputes `T`, the proofs, the session keys, the four vector frames and both
  stream digests; output `node_out.json`. Python and Node agree on every value.
* Run: `python -I pma_reference.py > pma_out.json` and `node pma_crosscheck.js` from this folder.
