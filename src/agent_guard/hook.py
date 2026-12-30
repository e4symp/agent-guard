"""PreToolUse hook CLI: reads one JSON tool call on stdin, writes a decision."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import Decision, decide_safe
from .policy import MAX_JSON_BYTES, Policy, PolicyError, lint, load, strict_json

FORMATS = ("claude", "antigravity", "auto")


def _hint_format(argv: list[str] | None) -> str:
    args = sys.argv[1:] if argv is None else argv
    for i, a in enumerate(args):
        if a == "--format" and i + 1 < len(args):
            return "antigravity" if args[i + 1] == "antigravity" else "claude"
        if a.startswith("--format="):
            return "antigravity" if a.split("=", 1)[1] == "antigravity" else "claude"
    return "antigravity" if os.environ.get("AGENT_GUARD_FORMAT") == "antigravity" else "claude"


def _detect_format(fmt: str, payload: object) -> str:
    if fmt != "auto":
        return fmt
    if isinstance(payload, dict) and "toolCall" in payload and (
        "stepIdx" in payload or "conversationId" in payload
    ):
        return "antigravity"
    return "claude"


def render(d: Decision, fmt: str = "claude") -> str:
    msg = f"agent-guard [{d.code}]: {d.reason}"
    if fmt == "antigravity":
        return json.dumps({"decision": d.action, "reason": msg}, ensure_ascii=True)
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d.action,
                "permissionDecisionReason": msg,
            }
        },
        ensure_ascii=True,
    )


def _emit_error(stdout, d: Decision, fmt: str) -> int:
    stdout.write(render(d, fmt) + "\n")
    return 0 if fmt == "antigravity" else 2


def main(argv: list[str] | None = None, stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    hint = _hint_format(argv)
    try:
        ap = argparse.ArgumentParser(
            prog="agent-guard", description="Fail-closed PreToolUse permission guard."
        )
        ap.add_argument("--policy", default=os.environ.get("AGENT_GUARD_POLICY"),
                        help="policy JSON file (or $AGENT_GUARD_POLICY)")
        ap.add_argument("--bash", metavar="COMMAND", help="evaluate a shell command instead of reading stdin")
        ap.add_argument("--format", default=os.environ.get("AGENT_GUARD_FORMAT") or "claude",
                        choices=FORMATS, help="output wire format (or $AGENT_GUARD_FORMAT)")
        ap.add_argument("--check-policy", action="store_true",
                        help="validate policy, warn on shadowed ask_commands, and exit")
        ap.add_argument("--version", action="version", version=f"agent-guard {__version__}")
        ns = ap.parse_args(argv)
        if ns.format not in FORMATS or (ns.check_policy and ns.bash is not None):
            raise SystemExit(2)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        return _emit_error(stdout, Decision("deny", "usage_error", "invalid arguments"), hint)

    if ns.check_policy:
        try:
            if not ns.policy:
                raise PolicyError("no policy given (--policy or AGENT_GUARD_POLICY)")
            summary = lint(load(ns.policy))
        except PolicyError as exc:
            stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=True) + "\n")
            return 2
        stdout.write(json.dumps(summary, ensure_ascii=True) + "\n")
        return 0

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
        fmt = _detect_format(ns.format, payload)
        d = decide_safe(payload, policy)
        if policy is None:
            d = Decision("deny", "policy_invalid", f"policy error: {err}")
        stdout.write(render(d, fmt) + "\n")
        return 0
    except BaseException:  # last resort: still fail closed
        try:
            return _emit_error(stdout, Decision("deny", "internal_error", "hook failure"), hint)
        except Exception:
            return 2


if __name__ == "__main__":
    sys.exit(main())
