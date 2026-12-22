# G1A.1 evidence - mutation-sensitivity harness (NOT product code)

Supports `docs/G1A1_KG1_AMENDMENT_EVIDENCE.md` (NT-26). `mutation_check.py` injects one defect at a time into a TEMPORARY COPY of
`src/claude_cad_bridge` and runs the protocol tests against that copy (pytest's `pythonpath` is overridden); the project tree is never
modified. It is not imported by the server and not collected by the test suite.

| File | Bytes | SHA-256 (LF-normalised) |
|---|---|---|
| `mutation_check.py` | 8242 | `ad156c836bc11b6c8dddd372c9c73ba7da3e75571e8ddb9c9b493180dbfd47aa` |
| `mutation_results.txt` | 6033 | `bcc04500bb6aad6d1b80d146c3398ce69087c3e143518872bf4d3273f83aaf1b` |
| `mutation_results_without_vector_tests.txt` | 1801 | `c158f9e4404a3983423a89347838f0f9aa4de764d97eca9d6af7d2d36a809558` |

* `mutation_results.txt` - all 42 mutants against the full protocol tests: **42 killed, 0 survived**.
* `mutation_results_without_vector_tests.txt` - the 12 amendment-specific mutants with the exact-vector tests deselected: **12 killed**.
* Run: `python docs/audit/g1a1_evidence/mutation_check.py [--no-vectors] [mutant-id-prefix ...]` (needs the project venv; passes the full environment to the child - a stripped one makes Windows create stray folders).
