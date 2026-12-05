"""Decision engine: (tool call, policy) -> allow | ask | deny. Deny always wins."""
from __future__ import annotations

import os
from dataclasses import dataclass

from . import commands, paths
from .policy import Policy

COMMAND_TOOLS = {"bash", "shell", "run_command", "terminal", "exec", "execute_command", "sh"}
COMMAND_KEYS = ("command", "cmd", "CommandLine")
READ_TOOLS = {"read", "read_file", "view", "view_file", "ls", "list_directory", "glob", "grep",
              "notebookread", "list_dir", "find_by_name", "grep_search"}  # fmt: skip
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file",
               "create_file", "replace_file_content", "write_to_file"}  # fmt: skip
PATH_KEYS = ("file_path", "path", "filePath", "notebook_path", "AbsolutePath", "TargetFile",
             "file", "filename", "directory", "SearchPath", "DirectoryPath", "paths")  # fmt: skip
MAX_NAME = 200


@dataclass(frozen=True)
class Decision:
    action: str  # allow | ask | deny
    code: str
    reason: str


@dataclass
class Ctx:
    policy: Policy
    cwd: str
    extra_ro: tuple = ()


def _deny(code: str, reason: str) -> Decision:
    return Decision("deny", code, reason)


def _strings(value, out: list[str], depth: int = 0) -> None:
    if depth > 6 or len(out) > 500:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _strings(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _strings(v, out, depth + 1)


def parse_payload(payload: object) -> tuple[str, dict, str]:
    """Normalise supported PreToolUse shapes; raise ValueError when malformed."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("payload must be a non-empty JSON object")
    call = payload
    if "toolCall" in payload or "tool_call" in payload:
        call = payload.get("toolCall", payload.get("tool_call"))
        if not isinstance(call, dict) or not call:
            raise ValueError("toolCall must be a non-empty object")
    name = call.get("tool_name", call.get("name", call.get("tool")))
    args = call.get("tool_input", call.get("input", call.get("arguments", call.get("args"))))
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME:
        raise ValueError("missing or invalid tool name")
    if not isinstance(args, dict) or not args:
        raise ValueError("missing or empty tool input")
    cwd = payload.get("cwd", call.get("cwd"))
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise ValueError("invalid cwd")
    return name.strip(), args, cwd or os.getcwd()


def _worst(findings: list[commands.Finding]) -> commands.Finding | None:
    best = None
    for f in findings:
        if best is None or commands.LEVEL[f.level] > commands.LEVEL[best.level]:
            best = f
    return best


def decide(payload: object, policy: Policy) -> Decision:
    try:
        name, args, cwd = parse_payload(payload)
    except ValueError as exc:
        return _deny("malformed_request", str(exc))
    extra_ro = (policy.source,) if policy.source else ()
    ctx = Ctx(policy, cwd, extra_ro)
    lname = name.lower()

    if lname in COMMAND_TOOLS:
        cmd = next((args[k] for k in COMMAND_KEYS if k in args), None)
        if not isinstance(cmd, str) or not cmd.strip():
            return _deny("malformed_request", "missing or empty command")
        worst = _worst(commands.analyze(cmd, ctx))
        if worst is None:
            return Decision("allow", "explicit_allow", "all commands explicitly allowed")
        return Decision(worst.level, worst.code, worst.reason)

    write = lname in WRITE_TOOLS
    known_path_tool = write or lname in READ_TOOLS
    if known_path_tool:
        found: list[str] = []
        for key in PATH_KEYS + (("pattern",) if lname in ("glob", "find_by_name") else ()):
            if key in args:
                _strings(args[key], found)
        if write and not found:
            return _deny("malformed_request", "write tool without a path")
    else:
        found = []
        _strings(args, found)
        found = [s for s in found if len(s) <= 4096 and "\n" not in s]
    for s in found:
        try:
            hit = paths.check_word(s, cwd, policy, write=write, extra_ro=extra_ro)
        except Exception:
            return _deny("parse_error", "cannot evaluate path safely")
        if hit:
            return _deny(*hit)

    if lname in policy.allow_tools:
        return Decision("allow", "explicit_allow", f"tool '{name}' explicitly allowed")
    if policy.default_action == "allow":
        return Decision("allow", "default_action", "default_action is allow")
    return Decision(policy.default_action, "default_action", f"tool '{name}' not explicitly allowed")


def decide_safe(payload: object, policy: Policy | None) -> Decision:
    """Never raises; every internal error becomes deny."""
    if policy is None:
        return _deny("policy_invalid", "no valid policy loaded")
    try:
        return decide(payload, policy)
    except Exception as exc:  # fail closed
        return _deny("internal_error", f"internal error: {type(exc).__name__}")
