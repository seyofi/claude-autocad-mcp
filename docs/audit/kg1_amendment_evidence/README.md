# KG-1 amendment - scratch design evidence (NOT project code)

Supports `docs/G1A_KG1_HANDSHAKE_AMENDMENT_PROPOSAL.md` (status: PROPOSED, design only, 2026-12-01). These files are **reference
computations used to produce and cross-check the proposed test vectors**. They are not imported by the MCP server, not collected by
the test suite, and not an implementation of the connector or of any transport. They read and write nothing outside their own folder.

| File | Bytes | SHA-256 |
|---|---|---|
| `kg1_reference.py` | 9285 | `cedd372e8c1af5d2d65b49e61c85f7164800548d3869d28957c91bc8634a5d02` |
| `kg1_crosscheck.js` | 2310 | `e84d63ea8f65d2f34b650aa04687371d87a22afc7df9a5f2571e32c2aedb6534` |
| `py_out.json` | 4839 | `c7730203f93ee15c2a9fd04cc4f0a7276bc6656162bd51dfcb161689f3cef56a` |
| `node_out.json` | 270 | `417cf1a07663263e29a5336b1d71247939ac86c3f91e83768aae5e41d2ada082` |
| `kg1_mutation_table.txt` | 5553 | `355ec18efa5632f0d68c5887b3fe3c6b21e3edb2d97412501f9d7c2bf46d3daf` |

* `kg1_reference.py` (Python, standard library) computes the proposed transcript, proofs and optional key-confirmation proof with two
  independent canonical-JSON serialisers (library and hand-written), the accepted v1 proofs for comparison, and an exhaustive
  parameter-mutation experiment (55 mutations). `py_out.json` is its output; `kg1_mutation_table.txt` lists every mutation with the
  resulting proof (its SHA-256 is recorded in the proposal).
* `kg1_crosscheck.js` (Node.js, OpenSSL HMAC/SHA-256, its own serialiser) recomputes the same transcript and proofs; `node_out.json` is
  its output. Python and Node agree on every value (H/A lengths, T, proof_s, proof_c, ok_proof).
* Run (optional, from this folder): `python -I kg1_reference.py > py_out.json` and `node kg1_crosscheck.js`.
