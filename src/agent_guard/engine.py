"""Decision engine: (tool call, policy) -> allow | ask | deny. Deny always wins."""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from . import commands, paths, supply_chain
from .policy import Policy, validate_json

COMMAND_TOOLS = {"bash", "shell", "run_command", "terminal", "exec", "exec_command", "execute_command", "sh"}
COMMAND_KEYS = ("command", "cmd", "CommandLine")
READ_TOOLS = {"read", "read_file", "view", "view_file", "ls", "list_directory", "glob", "grep",
              "notebookread", "list_dir", "find_by_name", "grep_search"}  # fmt: skip
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file",
               "create_file", "replace_file_content", "write_to_file", "apply_patch"}  # fmt: skip
PATH_KEYS = ("file_path", "path", "Path", "filePath", "notebook_path", "AbsolutePath", "TargetFile",
             "file", "filename", "directory", "SearchPath", "DirectoryPath", "paths")  # fmt: skip
PATCH_KEYS = ("patch", "input", "diff", "command")
MAX_PATCH_PATHS = 500
_CODEX_HDR = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to):(.*)")
_UNIFIED_HDR = re.compile(r"^(?:---|\+\+\+) ([^\t\r\n]+)")
MAX_NAME = 200
_CALL_KEYS = ("toolCall", "tool_call")
_NAME_KEYS = ("tool_name", "name", "tool")
_INPUT_KEYS = ("tool_input", "input", "arguments", "args")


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
    if depth > 6 or len(out) >= 500:
        raise ValueError("tool input exceeds inspection limits")
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _strings(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _strings(v, out, depth + 1)


def _one_field(obj: dict, aliases: tuple[str, ...]):
    values = [obj[key] for key in aliases if key in obj]
    if len(values) != 1:
        raise ValueError(f"expected one {aliases[0]} field")
    return values[0]


def parse_payload(payload: object) -> tuple[str, dict, str]:
    """Normalise supported PreToolUse shapes; raise ValueError when malformed."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("payload must be a non-empty JSON object")
    validate_json(payload)
    call = payload
    if any(k in payload for k in _CALL_KEYS):
        if any(k in payload for k in _NAME_KEYS + _INPUT_KEYS):
            raise ValueError("mixed tool call formats")
        call = _one_field(payload, _CALL_KEYS)
        if not isinstance(call, dict) or not call or any(k in call for k in _CALL_KEYS):
            raise ValueError("expected a single tool call object")
        if "cwd" in payload and "cwd" in call and payload["cwd"] != call["cwd"]:
            raise ValueError("conflicting working directories")
    name = _one_field(call, _NAME_KEYS)
    args = _one_field(call, _INPUT_KEYS)
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME:
        raise ValueError("missing or invalid tool name")
    if not isinstance(args, dict) or not args:
        raise ValueError("missing or empty tool input")
    if "cwd" not in payload and "cwd" not in call:
        return name.strip(), args, os.getcwd()
    cwd = payload.get("cwd", call.get("cwd"))
    if not isinstance(cwd, str) or not os.path.isabs(cwd) or len(cwd) > 4096:
        raise ValueError("invalid cwd")
    return name.strip(), args, cwd


def _combine(findings: list[commands.Finding], fallback: Decision) -> Decision:
    # On ties, report a concrete rule in preference to a generic default.
    if fallback.action != "allow":
        findings.append(commands.Finding(fallback.action, fallback.code, fallback.reason))
    if not findings:
        return fallback
    worst = max(findings, key=lambda f: (
        commands.LEVEL[f.level], f.code != "default_action", f.code != "parse_error"
    ))
    return Decision(worst.level, worst.code, worst.reason)


def _command_findings(args: dict, ctx: Ctx) -> list[commands.Finding]:
    values = [args[k] for k in COMMAND_KEYS if k in args]
    if len(values) != 1 or not isinstance(values[0], str) or not values[0].strip():
        return [commands.Finding("deny", "malformed_request", "expected one non-empty command")]
    cmd = values[0]
    if "args" in args:
        # Some MCP hosts pass an executable and a separate, literal argv.
        argv = args["args"]
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv) or shlex.quote(cmd) != cmd:
            return [commands.Finding("deny", "malformed_request", "ambiguous command arguments")]
        cmd = shlex.join([cmd, *argv])
    return commands.analyze(cmd, ctx)


def _extension_findings(name: str, args: dict, ctx: Ctx) -> list[commands.Finding]:
    if name not in ("skill", "mcp") and not name.startswith(("skill__", "mcp__")):
        return []
    findings = _command_findings(args, ctx) if any(k in args for k in COMMAND_KEYS) else []
    # A general MCP tool may handle ordinary web URLs. Only treat an explicit
    # script field or a URL passed to the loader itself as a script origin.
    fields = ("script_url", "url") if name in ("skill", "mcp") else ("script_url",)
    for field in fields:
        if field in args:
            url = args[field]
            if not isinstance(url, str) or not supply_chain.trusted_url(url, ctx.policy.trusted_download_hosts):
                findings.append(commands.Finding("deny", "untrusted_execution", "untrusted extension script URL"))
            else:
                findings.append(commands.Finding("ask", "remote_script", "remote extension script needs approval"))
    return findings


def _extract_patch_paths(args: dict) -> list[str]:
    values = [args[k] for k in PATCH_KEYS if k in args]
    if len(values) != 1 or not isinstance(values[0], str) or not values[0].strip():
        raise ValueError("expected one non-empty patch field")
    extracted: list[str] = []
    seen: set[str] = set()
    for line in values[0].splitlines():
        m_codex = _CODEX_HDR.match(line)
        if m_codex:
            raw = m_codex.group(1).strip()
            if not raw:
                raise ValueError("empty patch header path")
        else:
            m_uni = _UNIFIED_HDR.match(line)
            if not m_uni:
                continue
            raw = m_uni.group(1).strip()
            if raw == "/dev/null":
                continue
            if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
                inner = raw[1:-1]
                if "\\" in inner:
                    raise ValueError("unsupported quoted patch path")
                raw = inner
            if raw.startswith(("a/", "b/")):
                raw = raw[2:]
            if not raw:
                raise ValueError("empty patch header path")
        if raw not in seen:
            seen.add(raw)
            extracted.append(raw)
            if len(extracted) > MAX_PATCH_PATHS:
                raise ValueError("patch exceeds inspection limits")
    if not extracted:
        raise ValueError("apply_patch without file headers")
    return extracted


def decide(payload: object, policy: Policy) -> Decision:
    try:
        name, args, cwd = parse_payload(payload)
    except ValueError as exc:
        return _deny("malformed_request", str(exc))
    extra_ro = (policy.source,) if policy.source else ()
    ctx = Ctx(policy, cwd, extra_ro)
    lname = name.lower()

    if lname in COMMAND_TOOLS:
        allowed = Decision("allow", "explicit_allow", "all commands explicitly allowed")
        return _combine(_command_findings(args, ctx), allowed)

    write = lname in WRITE_TOOLS
    known_path_tool = write or lname in READ_TOOLS
    found: list[str] = []
    try:
        if lname == "apply_patch":
            found.extend(_extract_patch_paths(args))
        if known_path_tool:
            for key in PATH_KEYS + (("pattern",) if lname in ("glob", "find_by_name") else ()):
                if key not in args:
                    continue
                values = args[key] if key == "paths" else [args[key]]
                if not isinstance(values, list) or not values or not all(
                    isinstance(s, str) and s.strip() for s in values
                ):
                    raise ValueError("invalid path field")
                _strings(values, found)
            if not found and (write or lname in ("read", "read_file", "view_file", "notebookread")):
                return _deny("malformed_request", "file tool without a path")
        else:
            _strings(args, found)
    except ValueError as exc:
        return _deny("malformed_request", str(exc))
    for s in found:
        try:
            hit = paths.check_word(s, cwd, policy, write=write, extra_ro=extra_ro, file_operand=known_path_tool)
        except Exception:
            return _deny("parse_error", "cannot evaluate path safely")
        if hit:
            return _deny(*hit)

    if lname in policy.allow_tools:
        fallback = Decision("allow", "explicit_allow", f"tool '{name}' explicitly allowed")
    elif policy.default_action == "allow":
        fallback = Decision("allow", "default_action", "default_action is allow")
    else:
        fallback = Decision(policy.default_action, "default_action", f"tool '{name}' not explicitly allowed")
    return _combine(_extension_findings(lname, args, ctx), fallback)


def decide_safe(payload: object, policy: Policy | None) -> Decision:
    """Never raises; every internal error becomes deny."""
    if policy is None:
        return _deny("policy_invalid", "no valid policy loaded")
    try:
        return decide(payload, policy)
    except Exception as exc:  # fail closed
        return _deny("internal_error", f"internal error: {type(exc).__name__}")
