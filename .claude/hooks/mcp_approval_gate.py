#!/usr/bin/env python3
"""PreToolUse approval gate for the claude-cad-bridge MCP server (project policy, standard library only).

Fail-closed ALLOW-LIST:
  * An approved read-only tool called with NO arguments  -> "allow"  (no prompt, no classifier dependency).
  * ANY other tool of this server, or an approved tool called with arguments -> "ask": a HUMAN must approve.
    In auto mode a PreToolUse "ask" goes to the permission prompt; the classifier does not decide it
    (Claude Code docs, hooks > "PreToolUse ask decisions in auto mode").
  * Any internal error (bad stdin, bad types, exception) -> exit code 2 = the call is BLOCKED.
    .claude/settings.json additionally sets onFailure="block", so a crash, timeout or missing interpreter blocks too.

This hook can only make a call stricter or approve the allow-listed read-only tool; it never approves anything else.
Deny/ask RULES in settings are evaluated regardless of what this hook returns, and tools published with
_meta["anthropic/requiresUserInteraction"] still prompt a human even if this hook says "allow".

Only metadata is logged (UTC time, tool name, decision, number of argument keys) to logs/mcp_policy_decisions.log.
Argument VALUES are never read into the log.
"""

from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path

SERVER_PREFIX = "mcp__claude-cad-bridge__"
# Keep in sync with claude_cad_bridge.config.APPROVED_TOOL_NAMES (a test enforces this).
APPROVED_READ_ONLY = frozenset({SERVER_PREFIX + "cad_health_check"})

# CCB_AUDIT_LOG only redirects where the metadata-only audit line is written (used by the tests so that
# test traffic never mixes with the real decision log). It cannot change any decision.
LOG_FILE = Path(os.environ.get("CCB_AUDIT_LOG") or (Path(__file__).resolve().parents[2] / "logs" / "mcp_policy_decisions.log"))


def decide(payload: object) -> tuple[str | None, str, str, int]:
    """Return (decision, reason, tool_name, argument_key_count). decision None = no opinion."""
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    name = payload.get("tool_name")
    if not isinstance(name, str) or not name:
        raise ValueError("tool_name missing or not a string")
    if not name.startswith(SERVER_PREFIX):
        return None, "not a claude-cad-bridge tool", name, 0
    args = payload.get("tool_input")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return "ask", "tool_input is not an object; explicit human approval required", name, -1
    if name in APPROVED_READ_ONLY:
        if not args:
            return "allow", "approved read-only tool (policy allow-list), no arguments", name, 0
        return "ask", "approved tool called with unexpected arguments; explicit human approval required", name, len(args)
    return "ask", "tool is not on the read-only allow-list; explicit human approval required", name, len(args)


def _audit(name: str, decision: str | None, nargs: int, outcome: str) -> None:
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_name = name.replace("\n", " ").replace("\r", " ")[:200]
        with open(LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(f"{stamp} tool={safe_name} decision={decision} arg_keys={nargs} outcome={outcome}\n")
    except Exception:  # noqa: BLE001 - audit logging must never change the decision
        pass


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read())
        decision, reason, name, nargs = decide(payload)
    except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
        sys.stderr.write(f"mcp_approval_gate: refusing (fail-closed): {type(exc).__name__}: {exc}\n")
        _audit("<unparsed>", None, -1, "blocked-internal-error")
        return 2
    _audit(name, decision, nargs, "emitted" if decision else "no-opinion")
    if decision is None:
        return 0
    sys.stdout.write(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason,
                }
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
