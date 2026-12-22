# Rollback and recovery — complete, drilled procedure (Mission 3, 2026-11-30)

Status: **PROCEDURES DRILLED in disposable Git worktrees; the active project was never reset, cleaned or modified by the drills** (before/after snapshot of HEAD, status, index, refs, tracked-file digest, `.venv`/`.tools` file counts and the `backups\` digest is identical — evidence: [`docs/audit/rollback-drill-20261130.txt`](audit/rollback-drill-20261130.txt)).

## 0. Why this document exists (correction of two earlier commands)

Two earlier documents gave **incomplete** rollback commands:

| Where | Old command | Defect (demonstrated in the drill, run 1 section N and run 3 section D2) |
|-------|-------------|-----------------------------------------------------------------------------|
| `docs/SUPPLY_CHAIN.md` §7 (old) | `git checkout <baseline> -- requirements-lock.txt pyproject.toml scripts/setup.ps1` | `git checkout <tag> -- <paths>` restores or overwrites files but **never deletes files that were added later**. After it, **41 of the 43 changed paths still differed from the baseline** (30 added files + 11 modified files). |
| `docs/PERMISSION_POLICY.md` §3 (old) | `git checkout <baseline> -- .claude src tests` | Same defect: `tests/test_permission_policy.py`, `tests/test_supply_chain.py` and the hook files would have remained; docs/scripts/lock files were not covered at all. |

Both documents now point here. **Rule: a rollback is only "complete" when the resulting tree is byte-identical to the target commit's tree, and that is checked (§5).**

## 1. Audit of everything that changed since the baseline

Baseline = tag `baseline-pre-permission-remediation` = commit `3e419f1d5fda7bc80fe8c19784a28b950177b1ad`, tree `c7f586ac4d6642bdc0b5fc67ce836cb7168ed000` (31 tracked files).

### 1.1 Commits and tags

| Commit | Tag(s) | Content | Tracked files after |
|--------|--------|---------|---------------------|
| `3e419f1` | `baseline-pre-permission-remediation` | verified baseline before the permission-security remediation | 31 |
| `12961c6` | `layers-1-2-implemented` | human-approval gate: layer 1 (server marker, refuses flagged tools) + layer 2 (project hook) | 34 |
| `f1a7426` | `supply-chain-hardened-and-policy-evidence`, `checkpoint-before-mission3` | hash-pinned supply chain, audit evidence, policy evidence | 61 |
| *(this mission's documentation commit)* | `connector-design-complete` | Mission 3 design documents, docs-consistency test, evidence | see `git ls-tree -r --name-only connector-design-complete` |

`git log --oneline baseline-pre-permission-remediation..f1a7426` lists exactly two commits; there are no merges, no deleted paths and no renames between the baseline and `f1a7426` (`git diff --name-status -M` shows **30 A, 13 M, 0 D, 0 R**). Mission 3 itself adds only documents, one new test file (`tests/test_docs_consistency.py`), one evidence file, small edits to existing docs and two small edits to existing tests (a required-files list; absolute `System32` tool paths in the ACL test); it changes **no source under `src/`, no configuration, no dependency, no permission**.

### 1.2 Tracked files changed between the baseline and `f1a7426` (all 43)

**Added (30):**
`.claude/hooks/mcp_approval_gate.py` · `.claude/settings.json` · `docs/PERMISSION_POLICY.md` · `docs/SUPPLY_CHAIN.md` · `docs/audit/dependency-tree.txt` · 13 files `docs/audit/pip-audit-*.json` (`pip-audit-audit-tool-lock-pypi-20261130-131329Z.json`, `pip-audit-audit-tool-lock-pypi-20261130-131824Z.json`, `pip-audit-build-lock-pypi-20261130-131329Z.json`, `pip-audit-build-lock-pypi-20261130-131824Z.json`, `pip-audit-installed-runtime-env-osv-20261130-131824Z.json`, `pip-audit-installed-runtime-env-osv-AFTER-20261130-131547Z.json`, `pip-audit-installed-runtime-env-pypi-20261130-131329Z.json`, `pip-audit-installed-runtime-env-pypi-20261130-131824Z.json`, `pip-audit-installed-runtime-env-pypi-AFTER-20261130-131547Z.json`, `pip-audit-runtime-lock-osv-20261130-131329Z.json`, `pip-audit-runtime-lock-osv-20261130-131824Z.json`, `pip-audit-runtime-lock-pypi-20261130-131329Z.json`, `pip-audit-runtime-lock-pypi-20261130-131824Z.json`) · `requirements-build-hashed.txt` · `requirements-build.txt` · `requirements-hashed.txt` · `scripts/supply_chain/audit.ps1` · `scripts/supply_chain/dependency_tree.py` · `scripts/supply_chain/make_hashed_lock.py` · `scripts/supply_chain/requirements-audit-hashed.txt` · `scripts/supply_chain/requirements-audit.txt` · `scripts/supply_chain/summarize_audit.py` · `scripts/supply_chain/verify_environment.py` · `tests/test_permission_policy.py` · `tests/test_supply_chain.py`

**Modified (13):**
`CHANGELOG.md` · `README.md` · `SECURITY.md` · `docs/THREAT_MODEL.md` · `pyproject.toml` · `scripts/setup.ps1` · `src/claude_cad_bridge/config.py` · `src/claude_cad_bridge/server.py` · `src/claude_cad_bridge/tools/__init__.py` · `src/claude_cad_bridge/tools/base.py` · `src/claude_cad_bridge/tools/health.py` · `tests/test_environment.py` · `tests/test_security.py`

**Deleted (0).** The docs-consistency test (`tests/test_docs_consistency.py`) fails if a path in this list is missing here or if the count above is wrong.

### 1.3 State that is **not** in Git (ignored or external)

| Item | Size / count (2026-11-30) | In Git? | Rollback treatment |
|------|---------------------------|---------|--------------------|
| `.venv\` | 85.3 MB, 5,370 files | ignored | **Keep** during a rollback of source; **rebuild** with the *target commit's* `scripts\setup.ps1` if the target's dependency set differs (§4.5). Never delete with `git clean -x` on the active tree. |
| `.tools\` (audit venv) | 45.8 MB, 3,678 files | ignored | Disposable; `scripts\supply_chain\audit.ps1 -Bootstrap` recreates it. Only exists from `f1a7426` onward. |
| `backups\` | 3.6 MB, 8 files: `acl\*` (4 ACL snapshots), `claude_config\*` (config backup, `.sha256`, helper log), `venv\freeze_before_pip_upgrade.txt` | ignored | **Never delete as part of a source rollback** — it is the only copy of the pre-integration Claude config and the ACL snapshots. |
| `logs\mcp_policy_decisions.log` | 3 allow lines | ignored | Evidence; keep (append-only by convention). |
| `__pycache__\`, `.pytest_cache\`, `src\claude_cad_bridge.egg-info\` | generated | ignored | Safe to delete any time. |
| **Claude Desktop config** (`%LOCALAPPDATA%\Claude-Data\anthropicpbc.claude_fnn82j28hfe8t\claude_desktop_config.json`) | 1 JSON key of ours | **external** | Separate rollback (§4.6). Owned and rewritten by the app. |
| **ACLs** on `D:\Claude-CAD-Bridge` | — | **external (NTFS)** | Separate rollback (§4.7). |
| Registry / PATH / environment / services / scheduled tasks | none created | — | Nothing to undo (verified in earlier missions; Mission 3 changed none). |

### 1.4 Observation made during this audit: the Claude Desktop config hash changed without any action of ours

The documented hash of the config file (`DB1C0BEC…`, 4,210 bytes, written at integration time) no longer matches: it is now `B565172B868C9E86225D15F8D8730D6681FED83A40AC22BF572429B2EDD4EA01` (4,323 bytes, last written 17:00:29 local). A value-masked comparison (key names only; values never printed) shows: `mcpServers` is **exactly** the single approved entry; `coworkUserFilesPath` is unchanged; the top-level key order changed; no preference key was added or removed; **only the value of `preferences.epitaxyPrefs` changed**. **Inference (not proof):** the running app rewrote its own preferences (it owns the file and re-serialises it; see THREAT_MODEL N-6). **Consequences:** (a) any hash recorded in this repository for that file is *point-in-time*, not an invariant; (b) restoring the saved backup wholesale would also revert app preferences, so the **surgical** rollback (§4.6) is the correct one; (c) integrity monitoring of that file must compare the `mcpServers` object, not the file hash.

## 2. Principles

1. **Never destructive on the active tree.** Every procedure below either works in a *new* directory/worktree or is history-preserving. The one destructive procedure (R-C) is restricted to disposable worktrees.
2. **Verify, don't assume.** A rollback is accepted only if `git write-tree`/`HEAD^{tree}` equals the target's tree **and** the filesystem digest matches (§5).
3. **Ignored artefacts are not rolled back by Git.** They are handled explicitly (§1.3).
4. **`git clean -x` is forbidden on the active tree.** The drill's dry run (run 1, section C) shows what `-x` would remove: `.venv\`, `.tools\`, `backups\` and the log — including the only backup of the Claude config.

## 3. Choosing a procedure

| Goal | Procedure | Destructive? | Drilled |
|------|-----------|--------------|---------|
| Look at / run the baseline without touching anything | **R-A** side-by-side worktree | no | yes (run 1 §A, run 2) |
| Return the project to the baseline but keep history | **R-B** `git revert --no-commit` | no (history kept) | yes (run 1 §B) |
| Undo only one layer/step (e.g. supply chain) | **R-D** `git restore --source=<tag>` | working-tree change only | yes (run 3 §D2, §D3) |
| Return the active project to the baseline, discarding later commits | **R-C** reset | **yes** — only after an explicit owner decision; only the *tracked-file* part is ever run on the active tree | yes, **in a disposable worktree only** (run 1 §C) |

## 4. Procedures (PowerShell/Git Bash; run from `D:\Claude-CAD-Bridge`)

Targets: `$T` = any of `baseline-pre-permission-remediation`, `layers-1-2-implemented`, `supply-chain-hardened-and-policy-evidence`.

### 4.1 R-A — side-by-side checkout (recommended first step; touches nothing)

```powershell
git worktree add --detach "D:\Claude-CAD-Bridge\backups\rollback\$T" "refs/tags/$T"
# inspect / run it; when finished:
git worktree remove --force "D:\Claude-CAD-Bridge\backups\rollback\$T"; git worktree prune
```

The worktree lives under the ignored `backups\` folder, so it cannot be committed by accident. It contains **only tracked files** — create its own `.venv` (§4.5) if you need to run it.

### 4.2 R-B — history-preserving rollback of the whole range (non-destructive)

```powershell
git status --porcelain                      # must print nothing (clean tree)
git revert --no-commit $(git rev-list "refs/tags/baseline-pre-permission-remediation..HEAD")   # newest first
git diff --cached --quiet refs/tags/baseline-pre-permission-remediation; $LASTEXITCODE   # 0 => index equals the baseline tree
git commit -m "revert: return to baseline-pre-permission-remediation"                     # only when you really want it
```

If a conflict stops the revert: `git revert --abort` restores the pre-revert state.

### 4.3 R-D — partial rollback (one step or a set of paths) — **complete** version of the earlier commands

```powershell
# all tracked files back to tag $T, including DELETION of files added after $T (non-overlay restore)
git restore --source="refs/tags/$T" --staged --worktree -- .
# only some paths (the old PERMISSION_POLICY command, now complete):
git restore --source="refs/tags/baseline-pre-permission-remediation" --staged --worktree -- .claude src tests
# undo ONLY the supply-chain step:
git restore --source="refs/tags/layers-1-2-implemented" --staged --worktree -- .
```

`git restore` (default non-overlay mode) removes tracked files that do not exist in the source tree; `git checkout <tag> -- <paths>` does not. Drill results: `-- .` to the baseline → tree **identical**; paths-only form → 0 differing files inside those paths and the added test files and hook **removed**; `layers-1-2-implemented` → tree **identical**, supply-chain files gone, layer-2 hook still present. After `git restore`, the deletions are *staged*: review with `git status`, then commit, or return to the previous state with `git restore --staged --worktree --source=HEAD -- .` (standard Git behaviour; this last "undo the undo" step was **not** drilled).

### 4.4 R-C — destructive reset (**disposable worktree only**; never run on the active tree)

```powershell
# inside a worktree created by R-A only (the drill's guard refuses anything else)
git reset --hard "refs/tags/$T"
git clean -ndx        # DRY RUN first - read it
git clean -fdx        # removes untracked AND ignored files (fake .venv/.tools/backups included in the worktree)
```

On the active tree the equivalent is **R-D with `-- .`** plus manual deletion of generated artefacts (`__pycache__`, `.pytest_cache`, `*.egg-info`) — never `-x`.

### 4.5 Rebuilding the environment after a rollback

* Rolling back **source only** (R-B/R-D) does not require a new venv for any tag: the pinned dependency set is the same in all three commits except the added `pip 26.3`/`setuptools 84.2.1` (build tooling).
* To get exactly the target's environment: `.\scripts\setup.ps1` **from the target tree** (baseline = unhashed install of `requirements-lock.txt`, which re-introduces R-12 and CVE-2026-13346 in pip 26.1.2 — acceptable only for forensic comparison; `f1a7426` onward = hash-enforced). Verify with `.\scripts\setup.ps1 -CheckOnly -Deep`.
* Drill note: running the **baseline test-suite** in a baseline worktree (scratch interpreter with the baseline's `src` first on `sys.path`, dependencies read from the active venv) gave **116 passed, 1 skipped, 6 failed (123 collected)**; all six failures are in `tests/test_environment.py` and are *location* assertions that need a `.venv` inside the project folder (`sys.prefix == <tree>\.venv`; `run.ps1`/`setup.ps1` refuse a missing venv; the direct-launch test hits `FileNotFoundError` for `<tree>\.venv\Scripts\python.exe`). With that file excluded: **111 passed, 1 skipped**. I did **not** build a venv inside the worktree, so "baseline tests green *with its own venv*" is **not demonstrated** — only that the baseline code and its non-environment tests run.

### 4.6 Claude Desktop config (external) — surgical rollback, not file restore

Use `docs/INTEGRATION_READINESS.md` §4b **manual alternative** (quit Claude Desktop completely → remove only the `mcpServers."claude-cad-bridge"` key → validate JSON → start the app → confirm the server is gone). Do **not** restore `backups\claude_config\claude_desktop_config.20261130-152301.json` over the live file unless you accept reverting every app preference changed since 15:23 (see §1.4). Nothing else was registered (no extension, service, registry value).

### 4.7 ACLs (external)

`icacls "D:\Claude-CAD-Bridge" /reset /T` returns the tree to inherited permissions (`docs/ACL_HARDENING.md` §4; `/restore` of the snapshot needs elevation — THREAT_MODEL N-8). A rollback of Git state does **not** change ACLs.

### 4.8 What a *future* connector adds to rollback (design requirement, nothing exists yet)

Kill switch `CCB_DISABLE` (closes the pipe, deletes the per-run key file), removal of the `.bundle`/NETLOAD entry, and removal of the `mcpServers` entry are the **entire** rollback of the read-only phase: it never modifies a drawing, so there is no drawing data to restore. A future COMMIT phase must add: one undo group per commit, a pre-commit state hash in the audit record, and a recovery runbook (see `AUTOCAD_CONNECTOR_SECURITY_ARCHITECTURE.md` AD-14).

## 5. Verification recipe (applies to every procedure)

```powershell
git status --porcelain --ignored                       # worktree: expect empty after R-C; active tree: only the known ignored items
git rev-parse "HEAD^{tree}"                            # or: git write-tree   (index)  -> must equal: git rev-parse "refs/tags/$T^{tree}"
python -I scratch\fs_digest.py <dir> all               # file-set + content digest; compare against a fresh R-A worktree of the same tag
```

`fs_digest` = SHA-256 over sorted `relative-path NUL sha256(content) NL` lines, excluding the top-level `.git` entry. Reference digests from the drill: baseline `files=31 b27a620e…60a7`, layers-1-2 `files=34 ada2773a…46db`.

## 6. Drill results (2026-11-30, UTC)

| Section | What was done (disposable worktrees under `backups\rollback_drill\`) | Result |
|---------|----------------------------------------------------------------------|--------|
| A | worktree at the baseline tag | tree = `c7f586ac…`; status clean; 31 files; digest `b27a620e…` |
| N (negative control) | the **old** partial command on a worktree at HEAD | **41 paths still differ** (30 A + 11 M); filesystem digest ≠ baseline → *old procedure incomplete (confirmed)* |
| B | `git revert --no-commit $(git rev-list baseline..HEAD)` | exit 0, 0 conflicts; index == baseline tree; digest == A |
| C | dirty worktree (edit, deletion, untracked file, fake ignored `.venv/.tools/backups/logs/caches`) → `reset --hard` + `clean -fdx` | tree == baseline; status empty; digest == A. Dry run listed the `-x` victims (`.venv`, `.tools`, `backups`, log, caches) |
| D1 | `git restore --source=<baseline> --staged --worktree -- .` | index tree == baseline tree; digest == A |
| D2 | same with paths `.claude src tests` | 0 differing files in those paths; added tests + hook removed; other paths untouched (as intended) |
| D3 | `git restore --source=layers-1-2-implemented …` | tree == layers-1-2; supply-chain files gone; hook present |
| T | baseline tests in the baseline worktree | 116 passed / 1 skipped / 6 environment-location failures (§4.5) |
| X | cleanup | `git worktree list` = 1 entry; drill folder and `.git\worktrees` removed |
| **Active tree** | snapshot before vs after runs 1 and 3 | **identical** (HEAD `f1a7426`, status 0 lines, index digest, refs digest, 61-file tracked digest, `.venv` 5,370 files, `.tools` 3,678 files, `backups` digest/8 files) |

Safety design of the drill itself: every destructive Git command ran with `git -C <worktree>` after a guard that aborts unless the path is under `backups\rollback_drill\`, `<path>\.git` is a *file* (linked worktree) and the absolute git-dir contains `/.git/worktrees/`. The drill scripts are scratch tools and are not part of the project.

## 7. Recovery matrix

| Incident | First action | Procedure | Verify |
|----------|--------------|-----------|--------|
| A commit broke tests | `git revert <commit>` (single) | R-B for one commit | full suite |
| Suspect policy/hook tampering (P-3) | `git diff` of `.claude/` | R-D paths `.claude` from the last good tag | `tests/test_permission_policy.py` |
| Suspect dependency tampering | `.\scripts\setup.ps1 -CheckOnly -Deep` | rebuild venv from hashed locks | verifier exit 0 |
| Claude Desktop misbehaves after integration | close the app fully | §4.6 | server absent from tool list |
| Need the baseline for comparison | — | R-A | tree hash equal |
| Everything broken | — | R-A at the last known-good tag in a *new* folder, copy back only reviewed files | §5 |
