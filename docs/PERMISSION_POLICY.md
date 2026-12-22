# MCP permission policy — human approval for state-changing operations

> **Historical record (POC-01, 2026-11-30).** This document describes the first phase: a server with one tool and no AutoCAD connection.
> The current state, six read-only tools and the AutoCAD plug-in, is described in [AUTOCAD_READ_CONNECTOR.md](AUTOCAD_READ_CONNECTOR.md); the security
> properties that hold today are in [SECURITY.md](../SECURITY.md).

Mission date: **2026-11-30**. Sources: Claude Code documentation (code.claude.com/docs: *permission-modes*, *permissions*, *hooks*, *mcp*, *settings*, *auto-mode-config*, fetched 2026-11-30),
the installed Claude Code CLI **2.1.330** bundled with Claude Desktop **6.28899.6.0**, and live tests in this project. Nothing below relies on an undocumented key.

## 1. What `permissionMode: auto` means (documented)

* Auto mode is a permission mode in which **a separate classifier model reviews actions instead of a human** ("Everything, with background safety checks"). It is the built-in starting mode for interactive/desktop sessions on v2.1.283+.
* Order of evaluation, first match wins: **(1) allow / ask / deny rules** → (2) read-only actions and in-project file edits → (3) everything else goes to the **classifier**.
* In auto mode the classifier **does not decide** (a) tools matched by an explicit **ask** rule, (b) MCP tools marked `requiresUserInteraction`, (c) a PreToolUse hook's `"ask"` — those go to the human prompt. **Deny** rules block in every mode.
* It "reduces permission prompts but does not guarantee safety" (documentation's own warning). After 3 consecutive / 20 total classifier blocks it falls back to prompting.
* Observed here: the first health-check call was recorded as `{"decision":"accept","source":"config","reasonType":"classifier"}` — approved automatically, no human.

## 2. Controls that can force or forbid, and their reach

| Control | Where | Forces a human? | Applies to |
|---------|-------|-----------------|------------|
| `_meta["anthropic/requiresUserInteraction"]: true` on a tool in `tools/list` | **The MCP server** (this project, layer 1) | **Yes — every call, every mode** (incl. `auto`, `bypassPermissions`); no "don't ask again"; allow rules and hook approvals cannot skip it; in `dontAsk`/unattended `-p` runs it is denied | Every Claude Code session that connects to the server, wherever it runs |
| `permissions.ask` rule `mcp__claude-cad-bridge__*` / `…__<tool>` | A settings file | Yes, every mode; but **ask beats allow** (deny > ask > allow), so it cannot exempt the read-only tool | Sessions that load that settings file |
| PreToolUse hook returning `ask` / `deny` / exit 2 | Settings `hooks` (project policy, layer 2) | `ask` → human prompt (classifier does not decide); `deny`/exit 2 → blocked; `onFailure:"block"` → a failing hook blocks | Sessions that load that settings file |
| `permissions.deny` rule | A settings file | Blocks in every mode (before the server is reached) | Same |
| `permissions.defaultMode: "default"` (Manual) | Settings (`auto` is ignored from project files; other modes apply) | Prompts for most actions (not only MCP) | Heavy-handed; **not applied** — it would end delegated autonomy |
| Managed settings (`disableAutoMode`, `allowManagedHooksOnly`, …) | `managed-settings.json` (system-wide) | Strongest | **Not applied**: system-wide change, outside the delegated scope |

**Scope answers.** The desktop app "reads the same settings files as the CLI". Project settings (`.claude/settings.json`) reach only sessions whose working directory is this project; user settings (`~/.claude/settings.json`, absent today) would reach every Code session. **Chat/Cowork** sessions use the app's own connector approval UI, which the Claude Code documentation does not cover — not tested here. A *denied* request is blocked before the server executes (proved live, §4).

## 3. Implemented policy (two independent layers, no grants, no mode change)

**Layer 1 — the server declares the approval requirement (travels with the server):**
`ToolSpec.read_only` is mandatory (no default). A tool with `read_only=False` is published with `_meta: {"anthropic/requiresUserInteraction": true}` (JSON boolean) and `readOnlyHint:false, destructiveHint:true`, **and** the server refuses to start with any such tool while `config.ALLOW_STATE_CHANGING_TOOLS` is `False` (a constant, not read from env or requests). So a future write tool cannot be published without the human-approval marker, and cannot be registered at all without a deliberate, reviewed code change.

**Layer 2 — project approval gate** (`.claude/settings.json` + `.claude/hooks/mcp_approval_gate.py`, standard library only, exec-form hook, `onFailure:"block"`, 15 s timeout):
fail-closed **allow-list** for `mcp__claude-cad-bridge__*`: the approved read-only tool **without arguments** → `allow` (no classifier dependency); *anything else* (another tool, case/Unicode variants, extra arguments, non-object input) → `ask` (human); malformed input/any internal error → exit 2 (blocked). Metadata-only audit line per decision in `logs/mcp_policy_decisions.log` (no argument values; test-enforced).
The project settings file contains **no `permissions` block at all** — it grants nothing.

Rollback: **complete, drilled procedures are in [`ROLLBACK_AND_RECOVERY.md`](ROLLBACK_AND_RECOVERY.md)** (e.g. `git restore --source=refs/tags/baseline-pre-permission-remediation --staged --worktree -- .claude src tests`). *Correction (Mission 3):* the earlier text here, `git checkout baseline-pre-permission-remediation -- .claude src tests`, was **incomplete** — `git checkout <tag> -- <paths>` does not delete files added later (e.g. `tests/test_permission_policy.py`), as the drill demonstrated. Layer 1 is code, tagged `layers-1-2-implemented`; layer 2 can also be removed by deleting `.claude/`.

## 4. Evidence (this session's transcript + server/app logs, 2026-11-30 UTC)

| # | Test | Action | Recorded decision (`permissionDecision`) | Server executed? |
|---|------|--------|------------------------------------------|------------------|
| 0 | Baseline (before policy) | call | `accept / config / classifier` (12:24:05Z) — **automatic classifier, no human** | yes |
| T1 | **Positive**: gate active | call | `accept / source: hook / reasonType: hook`, `hook_success` exit 0 in 166 ms, audit line `decision=allow arg_keys=0` (13:07:41Z) | **yes** |
| T5a | Hook cannot start (script moved aside) | call | `reject / hook / hook:PreToolUse` — blocked (13:08:00Z). *Caveat:* Python exits 2 for a missing script, and exit 2 blocks by itself | **no** |
| T5b | Hook crashes with exit code **1** (not 0/2) | call | `reject / hook`, message *"failed; blocking because onFailure is 'block'"* (13:08:17Z) — proves `onFailure:"block"` independently | **no** |
| T2 | **Negative**: temporary deny rule in `.claude/settings.local.json` | call | `reject / source: user_reject / reasonType: rule / ruleSource: localSettings`; the hook had run and said *allow* — **the deny rule overruled it** (13:08:27Z) | **no** |
| T1′ | After removing the override and restoring the script (hash-verified) | call | `accept / hook / hook` (13:08:47Z) | yes |

Server side: `mcp-server-claude-cad-bridge.log` shows exactly **3** `tool cad_health_check executed` lines (calls 0, T1, T1′); the three blocked calls never reached it.
**Reading the labels:** `source:"user_reject"` on T2 does **not** mean a human clicked Deny — it is the label for a rule from a user-owned settings file; `reasonType:"rule"` + `ruleSource:"localSettings"` identify the rule. A genuine human dialog answer in this session (the earlier `AskUserQuestion`) is recorded as `source:"user_temporary"`. **No decision in these tests came from a human.**

Offline: 38 tests (`tests/test_permission_policy.py`) cover the hook's decision table, fail-closed behaviour, metadata-only logging, the settings file's shape and the layer-1 wire format (`_meta` as JSON `true`) with a synthetic tool that exists only inside pytest.

## 5. NOT verified (stated plainly)

* **The human-prompt path itself.** That a hook `ask` / `requiresUserInteraction` actually puts a dialog in front of a person in the desktop app — and that a *Deny* click blocks while an *Allow* click executes — rests on the documentation plus the offline checks. It cannot be proved without a human, and I will not simulate one. **Owner check (≈1 min, optional):** in a Code session on this project, ask Claude to call `cad_health_check` with an argument `{"x":1}`; the gate must show a prompt labelled `[settings]`; Deny → nothing runs (`logs\mcp_policy_decisions.log` shows `decision=ask`, the server log shows no new "executed" line).
* **Sessions outside this folder** are covered by layer 1 only (for flagged tools). A user-level copy of the gate would extend layer 2 — a change outside the project, **not made** (owner decision).
* **Chat/Cowork approval UI** not tested. **`disableAllHooks`** or managed policy could switch layer 2 off (same-user trust boundary).
* Hook `onFailure` needs Claude Code ≥ 2.1.295 (documented; the installed CLI is 2.1.330 and T5b proves it works). The docs give 2.1.292 as the minimum for the *mod*-related guarantee about `requiresUserInteraction`; the flag's own minimum version is not stated, and its live prompt behaviour is unverified (see above). **Re-verify after any Claude Desktop update.**
