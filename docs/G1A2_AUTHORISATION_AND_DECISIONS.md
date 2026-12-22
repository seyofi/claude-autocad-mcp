# G1A.2 — authorisation, interpretation and adopted decisions

**Recorded 2026-12-01.** Branch `feature/g1a2-per-message-authentication`, created from `proposal/per-message-authentication` at `8161295`. Nothing is merged into `main`.

## 1. The owner's order (chat, 2026-12-01, translated from Arabic)

> "Honestly I understand nothing. Continue the build entirely, with full permissions. This is an order from me to you."

Earlier in the same session the owner had written: "Do what is right in your view as lead engineer on the project; do not ask me, act", and, in the engineering review decision on PMA R2, that G1A.2 would be authorised only by an explicit owner step.

## 2. How this order is interpreted (so that nobody has to guess)

**Taken as authorised now:**
1. **Adopting every recommendation of `G1A2_PMA_R2_DECISION_SHEET_01.md`** (the owner delegated the engineering decisions and said they do not follow the sheet): receiver does not require canonical encoding; exact lower-case hyphenated UUID v4 pattern; the `cap` clamp written in the pseudo-code; floats rejected (`E_BAD_JSON`); `seq` bounded at 2^31 − 1; decoder limits restated; `v` is the integer token 3; stream digest defined; the model fixed for the non-string `reason` crash (O-5) and the reserved-counter test (O-9).
2. **G1A.2 — implementation of `CCB-IPC/3` in the Python reference model only**, with its tests, vectors, traceability, mutation check and the specification documents brought in line (R2 §12 impact list).

**Not taken as authorised by a general order, because each needs something specific that a general order cannot supply** (each is explained to the owner in plain words in the session report):
* **PF-01, the protocol freeze,** and with it **G1B** (any real transport, the named pipe, a .NET connector): the owner's own conditions require an *independent* verification of the amended text (run 2, deferred), an independent review of the key schedule, and the owner's signature. They cannot be given by the implementer.
* **Starting AutoCAD, connecting to it, or reading any real drawing (G2):** needs the open decisions RS-06 (what may leave the machine to a cloud model), the human host verification HV-01…06, and a human at the keyboard; nothing here is read-only-safe by itself.
* **Downloading or installing software (for example the .NET SDK):** each download needs its file, source and size to be stated and approved.
* Any change to Claude Desktop, user-level or managed configuration, new MCP tools, capability flags (`AUTOCAD_CONNECTED`, `DRAWING_ACCESS_ENABLED`, `DRAWING_WRITE_ACCESS_ENABLED`, `ALLOW_STATE_CHANGING_TOOLS` stay `False`), a merge into `main`, or approving a permission prompt on the owner's behalf.

## 2.1 Unchanged constraints on G1A.2 itself

No new import beyond the seven-module allowance (`base64, hashlib, hmac, math, re, secrets, struct`), scoped to `ipc_protocol` only; the MCP server and its registry (`cad_health_check` only) are not touched; no sockets, files, listeners or transport in the model; the sealed IP-01 packages, the references and the run-1 evidence are not modified (G1A.2 produces *new* artefacts); the flaky process-cleanup test stays a separate item (FT-01).

## 3. Decisions adopted (from the decision sheet; text amendments are made in the protocol document with this change)

| # | Decision | Where |
|---|----------|-------|
| 1 | Receivers do not require canonical encoding (the tag covers the exact bytes) | N-7 step 5 |
| 2 | UUID v4 text is exactly `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}` | N-8 |
| 3 | `cap = min(cap, 4194304)` is the first line of the receiver pseudo-code | N-8 |
| 4 | Floats (and any non-integer number token) in a received payload are `E_BAD_JSON` | N-7 step 5 |
| 5 | `seq` is an integer in `[1, 2^31 − 1]` | N-8 |
| 6 | Decoder limits L-06…L-11 restated; `v` is the integer token 3; the stream digest is SHA-256 of the concatenated frames in order | N-7, N-8 |
| 7 | A non-string `reason` makes the message "not a valid shutdown" (no exception) | model fix |
| 8 | At the reserved counter the test is "valid shutdown", not the `type` field | model fix |

## 4. Outcome (recorded when G1A.2 was completed, 2026-12-01)

G1A.2 was implemented **in the Python reference model only** on branch `feature/g1a2-per-message-authentication`; the evidence is [G1A2_PMA_EVIDENCE.md](G1A2_PMA_EVIDENCE.md). Engineering decisions taken while implementing (all disclosed there, none beyond the order above): **D-G1A2-1** after `E_UNEXPECTED_MODIFICATION` the connector answers, then sends `shutdown(fault)` and disables itself; **D-G1A2-2** a top-level JSON value that is not an object is `E_BAD_JSON` (fatal), as decision-sheet row 6 states; **D-G1A2-3** a constant or malformed key is refused by both ends; **D-G1A2-4** a late byte after the 5 s frame deadline kills the frame regardless of when the timer runs; **D-G1A2-5** the handshake cap uses the worst cases measured under the production schemas (`hello_ack` 509 bytes; Annex N quoted 521). The specification text was brought in line (`AUTOCAD_CONNECTOR_PROTOCOL.md` is `CCB-IPC/3`, Annex N is its §14); the design document R2 and every sealed IP-01 artefact were **not** modified.

**Still not authorised, and why (unchanged):** PF-01 and G1B need an independent verification of the amended text (IP-01 run 2, parked), an independent review of the key schedule and the owner's signature; AutoCAD, drawings and G2 need decisions RS-06 and HV-01…06 and a human at the keyboard; any download needs file, source and size to be approved first; no configuration, flag, tool or merge was touched.

## 5. The owner's instruction of 2026-12-02 (chat, translated from Arabic)

> "Create a folder on D:. Upload the project to GitHub and keep it updated with every execution. .NET 11 has been installed on the machine. Write me which program you need installed to finish building this project and I will install it at once. I approve your recommendations and give you full permission (without coming back to me or asking for permissions)."

**Read as:** (a) approval of the recommendations of the review of 2026-12-02: decisions D-G1A2-1, 2 and 6 stay as implemented; D-G1A2-13 is fixed as the session rule (specification S-16, test); the errata are folded into the documents; (b) a backup folder `D:\Claude-CAD-Bridge-Backup` and a **private** GitHub repository, refreshed at the end of every execution with `scripts/publish.ps1` (a standing instruction); (c) work proceeds in the recommended order without asking about each engineering choice.

**Still needs the owner in person, whatever the general permission:** signing in to GitHub (no credential is ever typed by the agent); installing software (the owner installs what is listed); anything that makes the project public; the independent verification (a context that has not seen the project) and the protocol freeze signature (PF-01 … PF-07); the cloud-disclosure decision RS-06; starting AutoCAD and reading a drawing (G2); approving permission prompts; capability flags and merging into `main` unless asked for by name.
