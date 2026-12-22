# POC-01 acceptance record

> **Historical record (POC-01, 2026-11-30).** This document describes the first phase: a server with one tool and no AutoCAD connection.
> The current state, six read-only tools and the AutoCAD plug-in, is described in [AUTOCAD_READ_CONNECTOR.md](AUTOCAD_READ_CONNECTOR.md); the security
> properties that hold today are in [SECURITY.md](../SECURITY.md).

Executed: **2026-11-30** (local time, UTC+03:00) · Python 3.13.14 x64 · Windows 11 Pro build 26300 · `mcp` 2.3.0 · non-elevated user.

**Verdict: COMPLETE** — all 15 acceptance criteria are met *as written*, with the disclosures and open findings listed at the bottom
(none of which is a Critical/High issue in the delivered code). *As of the original acceptance run* Claude Desktop integration was proposed, not performed; **it has since been performed
and verified — see the last addendum ("Claude Desktop integration test … PASSED")**. The server has **not** been connected to AutoCAD.

## Test evidence (all actually executed; outputs inspected)

| # | Command | Result |
|---|---------|--------|
| 1 | `powershell -NoProfile -File .\scripts\test.ps1 -v` (= `.venv\Scripts\python.exe -I -m pytest -v`) | **PASS — 117 passed, 0 failed, 37.12 s, exit 0** |
| 2 | Same suite in a **fresh copy** of the project bootstrapped from nothing by `scripts\setup.ps1` (new venv, 56 s) then `scripts\test.ps1 -q` | **PASS — 117 passed in 41.49 s, exit 0** (proves the lock file + scripts reproduce the environment) |
| 3 | `powershell -NoProfile -File .\scripts\setup.ps1 -CheckOnly` | **PASS** — `python 3.13.14 \| mcp 2.3.0 \| claude-cad-bridge 0.1.0` / `Environment OK.` (exit 0) |
| 4 | Manual smoke: official v2 `Client(StdioServerParameters(...))` against the real subprocess; raw handshake session | **PASS** — negotiated `2026-07-28`; tool list = `cad_health_check`; call returned the expected payload; extra argument → `isError`; unknown tool → `-32602` |
| 5 | Ad-hoc red-team probes (20 MB line, 200 000-deep nesting, invalid UTF-8, 3 000-call flood, odd request ids, homoglyph/RTL/NUL tool names) | **PASS** — server stayed up, exit 0, stdout contained 0 non-JSON lines |
| 6 | Global-environment check: `python -c "find_spec('mcp')"`, `python -m pip list` | **PASS** — `None`; only `pip 26.1.2` is installed globally |

### The 117 tests by module

| Module | Tests | Covers |
|--------|------:|--------|
| `tests/test_health.py` | 10 | Payload keys/values, schema validity, capability flags `false`, UTC timestamp freshness, version = package = pyproject, closed schemas, output-validation failures |
| `tests/test_server.py` | 20 | In-process and real-STDIO initialization; discovery; call; legacy handshakes 2025-03-26/06-18/11-25; **stdout protocol-only**; stray `print`/`os.write(1)` diverted to stderr; notifications; unknown method; malformed params; malformed JSON; call-before-initialize; 500 KB payload; clean shutdown; `terminate()`; CLI rejects transport/port options |
| `tests/test_security.py` | 76 | Allow-list and fail-closed registry; open schemas refused; 26 unknown tool names; 11 unexpected-argument payloads (no echo of keys/values); 6 non-object argument types; no FS side effects; 12 non-tool methods absent; AST scan (no subprocess/os/socket/eval/open/print…) **with positive control**; no CAD/DWG tokens or files; flags not overridable by env; `DEBUG` unavailable; log handlers never on stdout; secret canaries absent from logs; **no LISTENING/UDP sockets** (with positive control); no orphan processes after `terminate()` |
| `tests/test_environment.py` | 11 | Running inside `.venv`; not elevated; SDK is the official `mcp==2.3.0` located in the venv; all direct deps pinned with `==` and match installed; lock file matches installed; `pip check`; launch with the exact proposed command and a near-empty environment; launch through `scripts\run.ps1` (stdout stays protocol-only); `run.ps1` rejects unknown options; `setup.ps1 -CheckOnly`; required files exist |

## Acceptance criteria

| # | Criterion | Status | Evidence |
|---|-----------|:------:|----------|
| 1 | Project files exist in the approved directory | PASS | File inventory in README/CHANGELOG; `test_required_project_files_exist` |
| 2 | No unauthorized files outside the directory modified | PASS* | No config, registry, PATH, policy, AutoCAD or Claude file was written. \*Disclosed byproduct: pip's per-user cache and `%TEMP%` were written while installing the authorised dependencies (ENVIRONMENT.md) |
| 3 | Official MCP SDK used | PASS | `mcp==2.3.0` from PyPI (`modelcontextprotocol/python-sdk`), `test_official_mcp_sdk_is_installed_…` |
| 4 | Local virtual environment works | PASS | Created with `python -m venv`; tests run inside it; fresh bootstrap reproduced |
| 5 | MCP server starts using STDIO | PASS | `test_official_client_over_real_stdio_subprocess`, raw-session tests |
| 6 | Initialization succeeds | PASS | In-process, real STDIO, three legacy revisions + 2026-07-28 |
| 7 | Tool discovery succeeds | PASS | `test_tool_discovery_returns_only_health_check`, `tools/list` raw |
| 8 | `cad_health_check` succeeds | PASS | Structured result validated against its output schema |
| 9 | Automated tests pass | PASS | 117/117 |
| 10 | Security tests pass | PASS | 76/76 in `test_security.py` |
| 11 | Documentation complete | PASS | README, ENVIRONMENT, SECURITY, CHANGELOG, ARCHITECTURE, THREAT_MODEL, MCP_PROTOCOL, POC_ACCEPTANCE, CLAUDE_DESKTOP_INTEGRATION |
| 12 | Dependency versions recorded | PASS | `pyproject.toml` (direct `==` pins), `requirements-lock.txt` (35 packages), ENVIRONMENT.md |
| 13 | Claude Desktop integration proposal prepared | PASS | `docs/CLAUDE_DESKTOP_INTEGRATION.md` (method, exact fields, launch command, env, rollback, security) |
| 14 | No AutoCAD drawing accessed or modified | PASS | No DWG/DXF in the project; no AutoCAD API or file touched; source scan + `autocad_connected=false` |
| 15 | No Claude Desktop configuration changed | PASS *(as of this run; the later owner-authorised change is documented in the integration addendum)* | Nothing written; `claude_desktop_config.json` still shows `LastWriteTime 2026-11-30 14:09:26` (written by the app itself, before and unchanged during my inspection) and its contents were never opened |

## Addendum — post-ACL-hardening verification (2026-11-30, ~14:55 UTC+03:00)

| Command | Result |
|---------|--------|
| `powershell -NoProfile -File .\scripts\test.ps1 -q` (hardened ACLs, non-elevated) | **PASS — 123 passed, 0 failed, 38.94 s, exit 0** |
| Modules | `test_health` 10 · `test_server` 24 (+4: two more handshake revisions, raw modern-era flow, era lock-in) · `test_security` 78 (+2: ACL guard and its positive control) · `test_environment` 11 |
| ACL guard applied to the **pre**-hardening snapshot | Reports `{'AU': 6040, 'BU': 6040}` (would have failed); on the current tree it passes |
| Integrity after the work | Claude config SHA-256 `6CE99463…CCC58`, mtime `14:09:26` (unchanged); `D:\` root SDDL byte-identical; no AutoCAD/DWG interaction; no leftover scratch folders |

The earlier 117-test results above remain accurate for the state they describe. Details: `ACL_HARDENING.md`, `INTEGRATION_READINESS.md`, THREAT_MODEL §4.

## Addendum — Claude Desktop integration test (owner-authorised, 2026-11-30 15:23–15:25): **PASSED**

| Authorisation item | Result |
|--------------------|--------|
| 1 Confirm active config file | `%LOCALAPPDATA%\Claude-Data\anthropicpbc.claude_fnn82j28hfe8t\claude_desktop_config.json`. Confirmed by the app's own code (`getAppConfigPath`, *Open App Config File*) and, decisively, **at runtime**: the app launched the server from the entry written there. *(The owner did not click Edit Config; deviation recorded.)* |
| 2 Fully quit before editing | Done (force-closed by `taskkill /T /F`, disclosed; the helper waited 4 s for zero app processes) |
| 3 Backup, in project, git-ignored, ACL-protected | `backups\claude_config\claude_desktop_config.20261130-152301.json` (+ `.sha256`); `backups/` in `.gitignore`; inherits the hardened ACL; hash = original `6CE99463…` |
| 4 Validate JSON before/after | Valid before and after (checked by the helper and re-checked independently) |
| 5–6 Add only the entry; no other key touched | Diff = exactly +181 bytes; `command` `D:\Claude-CAD-Bridge\.venv\Scripts\python.exe`, `args` `["-I","-m","claude_cad_bridge.server"]`; all other keys identical; removing the insertion reproduces the backup byte-for-byte |
| 7 Restart; server recognised; exactly one tool | App log: *Connected to claude-cad-bridge (1 tools)*; keyword search returns only `cad_health_check` |
| 8–9 Run once; verify flags | Called once: `autocad_connected=false`, `drawing_access_enabled=false`, `drawing_write_access_enabled=false`, `poc_phase="POC-01"` |
| 10 Logs | Reviewed: no errors, no data exposure by the server; protocol 2025-11-25 (legacy); two benign app warnings and the app's PATH logging noted (THREAT_MODEL §5, I-2/I-3) |
| 11 Stop/rollback on anomaly | No anomaly → no rollback; one earlier attempt (helper v1) applied nothing and was corrected |
| 12 Report | This addendum + `INTEGRATION_RUN_LOG.md` + THREAT_MODEL §5 |

Post-integration suite: **123 passed** (35.7 s). AutoCAD never running; no DWG/DXF; no additional servers/tools/extensions/permissions/dependencies; no registry/PATH/system changes.

## Disclosures and open items (carried to the final report)

* **Not verified by design:** that Claude Desktop 6.28899.6.0 accepts the server, which config file it really reads, which protocol revision it speaks.
* **Open findings (updated 2026-11-30):** ~~R-11~~ *mitigated by ACL hardening*; R-12 (unhashed dependencies, no vulnerability scan), R-13/N-4 (SDK 2.x ↔ Claude Desktop live interop),
  R-7 (future write-path design gate) — see `docs/THREAT_MODEL.md` §4.3.
* **Not exercised by the suite:** the install/create path of `setup.ps1` (everything except `-CheckOnly`) was exercised only by the fresh-copy bootstrap above, not as an automated test; Linux/macOS are out of scope.
* The pre-existing `ENVIRONMENT.txt` was left untouched.
