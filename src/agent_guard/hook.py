"""PreToolUse hook CLI: reads one JSON tool call on stdin, writes a decision."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import Decision, decide_safe
from .policy import MAX_JSON_BYTES, Policy, PolicyError, load, strict_json


def render(d: Decision) -> str:
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d.action,
                "permissionDecisionReason": f"agent-guard [{d.code}]: {d.reason}",
            }
        },
        ensure_ascii=True,
    )


def main(argv: list[str] | None = None, stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    try:
        ap = argparse.ArgumentParser(
            prog="agent-guard", description="Fail-closed PreToolUse permission guard."
        )
        ap.add_argument("--policy", default=os.environ.get("AGENT_GUARD_POLICY"),
                        help="policy JSON file (or $AGENT_GUARD_POLICY)")
        ap.add_argument("--bash", metavar="COMMAND", help="evaluate a shell command instead of reading stdin")
        ap.add_argument("--version", action="version", version=f"agent-guard {__version__}")
        ns = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        stdout.write(render(Decision("deny", "usage_error", "invalid arguments")) + "\n")
        return 2

    try:
        policy: Policy | None
        try:
            if not ns.policy:
                raise PolicyError("no policy given (--policy or AGENT_GUARD_POLICY)")
            policy = load(ns.policy)
            err = None
        except PolicyError as exc:
            policy, err = None, str(exc)
        if ns.bash is not None:
            payload = {"tool_name": "Bash", "tool_input": {"command": ns.bash}}
        else:
            try:
                # Bypass the process locale and stdin's permissive surrogateescape.
                stream = getattr(stdin, "buffer", stdin)
                payload = strict_json(stream.read(MAX_JSON_BYTES + 1))
            except ValueError:
                payload = None
        d = decide_safe(payload, policy)
        if policy is None:
            d = Decision("deny", "policy_invalid", f"policy error: {err}")
        stdout.write(render(d) + "\n")
        return 0
    except BaseException:  # last resort: still fail closed
        try:
            stdout.write(render(Decision("deny", "internal_error", "hook failure")) + "\n")
        except Exception:
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
