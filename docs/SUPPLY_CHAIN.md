# Supply-chain security — finding R-12 (remediated 2026-11-30)

## 1. Before / after

| | Before | After |
|-|--------|-------|
| Runtime packages | 35 exact pins (`==`), **no hashes**, installed with plain `pip install -r` (wheels or sdists, any index) | Same 35 pins with **508 SHA-256 hashes**; installed with `--require-hashes --only-binary=:all: --no-deps` (no source builds → no install-time `setup.py` execution; only pypi.org) |
| Build backend / pip | `setuptools>=77` fetched **unpinned, unhashed** at each editable install; venv pip 26.1.2 (**CVE-2026-13346**) | `pip==26.3`, `setuptools==84.2.1` pinned **and hashed**; project installed with `--no-build-isolation` so exactly that backend is used |
| Vulnerability audit | none | `pip-audit` 2.10.1 in an isolated, hash-installed tools venv; 6 result sets, PyPI advisory data **and** OSV; reproducible via `scripts\supply_chain\audit.ps1` |
| Installed-file integrity | not checked | `verify_environment.py` re-hashes every installed file against `RECORD` (2,099 files in the live venv; detects modification **and deletion**) |
| Clean-room rebuild | not demonstrated | Built from nothing with `setup.ps1`: 93 s; **181 passed, 1 skipped** |

## 2. Inventory (exact; verified against the live venv)

* **Runtime/dev (requirements-hashed.txt, 35):** direct — `mcp 2.3.0`, `anyio 4.16.0`, `jsonschema 4.26.0` (runtime), `pytest 9.2.0` (dev); the other 31 are transitive. Full tree incl. extras: [`docs/audit/dependency-tree.txt`](audit/dependency-tree.txt) (35 reached, none unexplained; e.g. `cryptography`/`cffi`/`pycparser` come from `mcp → pyjwt[crypto]`).
* **Installer/build (requirements-build-hashed.txt, 2):** `pip 26.3`, `setuptools 84.2.1`.
* **Audit tool (scripts/supply_chain/requirements-audit-hashed.txt, 27, 376 hashes):** `pip-audit 2.10.1` and its dependencies; lives in `.tools\audit-venv` (inside the project, git-ignored), never in the runtime venv.
* **Not part of the runtime closure but present as code:** the HTTP/OAuth stack that `mcp` pulls in (`starlette`, `uvicorn`, `sse-starlette`, `httpx2`, `python-multipart`, `pyjwt`/`cryptography`, `pywin32`). It is loaded as imports by the SDK but **never serves or connects** in this STDIO-only server (no listeners — tested).
* **Compatibility:** CPython 3.13.14 win_amd64 — the generator proved an installable wheel exists for every pin; `pip check` clean; full suite green (123 → 182 tests incl. the new ones; 182 passed on the live project, 181 passed + 1 machine-specific ACL-guard skip in the clean room); `mcp` 2.3.0 unchanged (no major upgrades anywhere).

## 3. How the hashed lock is produced and enforced

`scripts/supply_chain/make_hashed_lock.py` reads an exact-pin file and writes every file hash of the pinned release from PyPI's own per-release JSON over HTTPS (wheels + sdist, like `pip-compile --generate-hashes`; stdlib only, generic User-Agent, only public names/versions sent). Its header records the source file's SHA-256, and a test fails if the pin file changes without regenerating.
Install: `setup.ps1` → build lock, then runtime lock, then `pip install --no-deps --no-build-isolation -e .`; verification: `pip check` + `verify_environment.py` (`-Deep` adds the per-file `RECORD` re-hash).

**Negative tests (run, with pip's real output):** tampered hash → *"THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE"* (Expected vs Got digests), exit 1, nothing installed · requirement without hash → *"Hashes are required in --require-hashes mode"*, exit 1 · unlisted package → same error, exit 1 · control with correct hashes installs. *(My first run of the tampered/missing cases was invalid — the packages were already installed from the control — and was redone in fresh venvs; only the redo is reported.)*

## 4. Vulnerability audit

Tool: **pip-audit 2.10.1** (hash-installed). Databases: PyPI's advisory data (PyPA advisory DB via pypi.org) and **OSV** (api.osv.dev) — live services, no version number; the audit time is the version. All JSON is in `docs/audit/` with the UTC stamp in the file name.

| Run (UTC) | Target | Result |
|-----------|--------|--------|
| 13:13:29Z | runtime lock · PyPI / OSV | 35/35 audited, **0** vulnerabilities (both) |
| 13:13:29Z | build lock (setuptools only) / audit-tool lock | **0** / **0** |
| 13:13:29Z | **installed runtime venv** (PyPI) | **1 finding: `pip 26.1.2` — CVE-2026-13346 / GHSA-qwm4-qh6w-59xr / PYSEC-2026-3721** (fixed in 26.2) |
| 13:15:47Z | installed runtime venv after upgrading pip to 26.3 · PyPI / OSV | **0 / 0** |
| 13:18:24Z | full wrapper run (`audit.ps1`): 6 result sets | **0** everywhere; exit 0 (1 package skipped: this unpublished project) |

**Finding analysis.** *What:* pip mishandles doubly-encoded package URLs returned by an index, allowing files to be written outside the intended location, even for wheels. *Severity:* the tool supplies no CVSS; my assessment is **Medium impact, Low likelihood here** — exploitation needs the installer to talk to a **malicious package index**; this project only ever uses pypi.org (no `--index-url`/`--extra-index-url`, enforced by a test), over HTTPS, wheels only, hashes enforced. *Duplicate:* the tool printed it twice because two advisory sources give the fix as "26.2" and "26.2.0" — one issue. *False-positive?* No — the version really was affected. *Remediation:* `pip 26.3` (same major line; hash-enforced upgrade; before/after audit above). *Residual:* the **global** Microsoft-Store Python still has pip 26.1.2 — outside this project, **not changed** (system-wide); this project never installs with it (it is used only to create venvs, then the venv's pip is upgraded from the hashed lock); `ensurepip` inside a freshly created venv briefly provides 26.1.2 until `setup.ps1` replaces it.

**Limits of the audit (do not over-read "0"):** advisory databases only know *published* vulnerabilities; they do not detect a malicious or typosquatted release, a compromised maintainer, or an unpublished flaw. The audit is a point-in-time check — re-run `scripts\supply_chain\audit.ps1` periodically and after any pin change.

## 5. Integrity cross-checks

* Live venv (installed ≈2 hours earlier, **no hashes**) vs clean-room venv (installed just now **with** hashes): `RECORD` hashes for all 35 packages — 2,062 file entries compared, **2,051 identical**; the 11 differences are all `Scripts\*.exe` console launchers that pip generates at install time (they embed each venv's own interpreter path — an inference, not separately verified). No library/package payload file differs → the packages installed earlier are the same artefacts that the hashes now pin.
* Two defects in my own tooling were found by positive controls and fixed: (1) `verify_environment.py` used `Distribution.files`, which **silently drops deleted files** on Python ≥ 3.12 — it now parses `RECORD` directly (a synthetic-package test proves modification **and** deletion are detected); (2) `audit.ps1` aborted on a harmless pip-audit stderr warning under PowerShell 5.1.
* Also fixed: the deprecated `project.license` table in `pyproject.toml` (setuptools stops accepting it after 2027-02-18) → `license = "LicenseRef-Proprietary"`.

## 6. Residual risk (R-12 after remediation: **Low–Medium, accepted**)

1. **Trust on first use of PyPI.** Hashes come from PyPI itself at generation time; a compromise of PyPI *at that moment* would lock in malicious hashes. Mitigation: the cross-check in §5 and re-generation only by reviewed diff (a hash change appears in `git diff`); a second independent hash source does not exist.
2. **Unknown/unpublished vulnerabilities and malicious releases** (see limits above). 
3. **Same-user tampering** with `.venv`, the lock files or the tools venv (trust boundary N-5): detectable by `verify_environment.py -Deep`, not preventable.
4. **Hash check protects installation, not runtime**: a package modified *after* install is caught only when the verifier is run (it is part of the test suite and `setup.ps1 -Deep`, not an always-on guard).
5. The pip advisory above on the global Store Python (outside scope).

## 7. Rollback

**Complete, drilled procedures: [`ROLLBACK_AND_RECOVERY.md`](ROLLBACK_AND_RECOVERY.md)** (to undo only this step: `git restore --source=refs/tags/layers-1-2-implemented --staged --worktree -- .`). *Correction (Mission 3):* the earlier text here — `git checkout baseline-pre-permission-remediation -- requirements-lock.txt pyproject.toml scripts/setup.ps1` — was **incomplete**: it left 41 of the 43 changed paths in place because `git checkout <tag> -- <paths>` never deletes files added later. The previous venv state is recorded in `backups\venv\freeze_before_pip_upgrade.txt` (git-ignored; `pip 26.1.2` was the only package changed — to roll back: `python -m pip install pip==26.1.2`, which re-introduces CVE-2026-13346, so prefer rebuilding from the locks). `.tools\` can be deleted at any time (`audit.ps1 -Bootstrap` recreates it).
