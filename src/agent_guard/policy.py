"""Policy loading and strict validation. Any problem raises PolicyError."""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

ACTIONS = ("allow", "ask", "deny")
MAX_JSON_BYTES = MAX_POLICY_BYTES = 1_000_000
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 10_000
MAX_INT_DIGITS = 640  # Also works with Python's smallest configurable integer limit.
_INT_LIMIT = 10 ** MAX_INT_DIGITS
_HOST = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I | re.ASCII
)
_LIST_FIELDS = (
    "allow_tools",
    "allow_commands",
    "deny_commands",
    "ask_commands",
    "sensitive_paths",
    "read_only_paths",
    "trusted_download_hosts",
)
_KNOWN = {"version", "default_action", "restrict_to_cwd", *_LIST_FIELDS}
_ASK_PREFIX = re.compile(
    r"^(?:\(\?[a-z]+\))*\^(?:\(\?[a-z]+\))*([A-Za-z0-9._-]+)(?=\\s|\\b|\(\?:\\s|\s|$)"
)


class PolicyError(Exception):
    pass


def validate_json(value: object) -> None:
    """Check the entire decoded tree, including metadata and direct API inputs."""
    remaining = MAX_JSON_BYTES
    nodes = MAX_JSON_NODES

    def check_string(s: str) -> None:
        nonlocal remaining
        if not isinstance(s, str) or len(s) > remaining or "\x00" in s:
            raise ValueError("invalid JSON string")
        remaining -= len(s.encode("utf-8"))  # Also rejects unpaired surrogates.
        if remaining < 0:
            raise ValueError("JSON string budget exceeded")

    def visit(item, depth):
        nonlocal nodes
        nodes -= 1
        if nodes < 0 or (depth >= MAX_JSON_DEPTH and isinstance(item, (list, dict))):
            raise ValueError("JSON exceeds inspection limits")
        if isinstance(item, dict):
            for key, child in item.items():
                check_string(key)
                visit(child, depth + 1)
        elif isinstance(item, list):
            for child in item:
                visit(child, depth + 1)
        elif isinstance(item, str):
            check_string(item)
        elif isinstance(item, int):
            if not -_INT_LIMIT < item < _INT_LIMIT:
                raise ValueError("JSON integer too large")
        elif item is not None and not (isinstance(item, float) and math.isfinite(item)):
            raise ValueError("invalid JSON value")

    visit(value, 0)


def strict_json(text: str | bytes) -> object:
    """Bound wire input and reject ambiguous JSON before schema validation."""
    if len(text) > MAX_JSON_BYTES or (isinstance(text, str) and len(text.encode("utf-8")) > MAX_JSON_BYTES):
        raise ValueError("JSON too large")
    if isinstance(text, bytes):
        text = text.decode("utf-8")  # json.loads(bytes) would also accept UTF-16/32.

    def integer(token):
        if len(token.lstrip("-")) > MAX_INT_DIGITS:
            raise ValueError("JSON integer too large")
        return int(token)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_number(_):
        raise ValueError("invalid JSON number")

    try:
        value = json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number, parse_int=integer)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    validate_json(value)
    return value


@dataclass(frozen=True)
class Policy:
    default_action: str = "deny"
    allow_tools: frozenset = frozenset()
    allow_commands: frozenset = frozenset()
    deny_commands: tuple = ()
    ask_commands: tuple = ()
    sensitive_paths: tuple = ()
    read_only_paths: tuple = ()
    source: str | None = field(default=None, compare=False)
    trusted_download_hosts: frozenset[str] = frozenset()
    restrict_to_cwd: bool = False


def _str_list(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
        raise PolicyError(f"'{key}' must be a list of non-empty strings")
    return value


def from_dict(data: object, source: str | None = None) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    try:
        validate_json(data)
    except ValueError as exc:
        raise PolicyError(f"invalid policy: {exc}") from None
    unknown = sorted(set(data) - _KNOWN)
    if unknown:
        raise PolicyError(f"unknown policy field(s): {', '.join(unknown)}")
    if type(data.get("version", 1)) is not int or data.get("version", 1) != 1:
        raise PolicyError("unsupported policy version")
    default = data.get("default_action", "deny")
    if default not in ACTIONS:
        raise PolicyError("'default_action' must be allow, ask or deny")
    restrict = data.get("restrict_to_cwd", False)
    if not isinstance(restrict, bool):
        raise PolicyError("'restrict_to_cwd' must be a boolean")
    lists = {k: _str_list(data, k) for k in _LIST_FIELDS}
    if any(not _HOST.fullmatch(h) for h in lists["trusted_download_hosts"]):
        raise PolicyError("'trusted_download_hosts' requires exact DNS host names")
    for key in ("deny_commands", "ask_commands"):
        for pat in lists[key]:
            try:
                re.compile(pat)
            except re.error as exc:
                raise PolicyError(f"invalid regex in '{key}': {exc}") from None
    return Policy(
        default_action=default,
        allow_tools=frozenset(x.lower() for x in lists["allow_tools"]),
        allow_commands=frozenset(x.lower() for x in lists["allow_commands"]),
        deny_commands=tuple(re.compile(p, re.I) for p in lists["deny_commands"]),
        ask_commands=tuple(re.compile(p, re.I) for p in lists["ask_commands"]),
        sensitive_paths=tuple(lists["sensitive_paths"]),
        read_only_paths=tuple(lists["read_only_paths"]),
        trusted_download_hosts=frozenset(h.lower() for h in lists["trusted_download_hosts"]),
        restrict_to_cwd=restrict,
        source=source,
    )


def load(path: str | Path) -> Policy:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("policy file too large")
        with p.open("rb") as stream:
            text = stream.read(MAX_POLICY_BYTES + 1)
    except PolicyError:
        raise
    except (OSError, ValueError) as exc:
        raise PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    try:
        data = strict_json(text)
    except ValueError as exc:
        raise PolicyError(f"invalid JSON: {exc}") from None
    return from_dict(data, source=str(p.resolve()))


def lint(policy: Policy) -> dict:
    """Return a compact JSON-serializable summary and rule-shadowing warnings."""
    warnings: list[dict[str, str]] = []
    if policy.default_action == "deny":
        for rx in policy.ask_commands:
            m = _ASK_PREFIX.match(rx.pattern)
            if m and m.group(1).lower() not in policy.allow_commands:
                cmd = m.group(1)
                warnings.append({
                    "pattern": rx.pattern,
                    "command": cmd,
                    "reason": f"ask_commands rule for '{cmd}' is shadowed by default_action 'deny'",
                })
    return {
        "ok": True,
        "version": 1,
        "policy": policy.source,
        "default_action": policy.default_action,
        "allow_tools": len(policy.allow_tools),
        "allow_commands": len(policy.allow_commands),
        "deny_commands": len(policy.deny_commands),
        "ask_commands": len(policy.ask_commands),
        "trusted_download_hosts": len(policy.trusted_download_hosts),
        "sensitive_paths": len(policy.sensitive_paths),
        "read_only_paths": len(policy.read_only_paths),
        "restrict_to_cwd": policy.restrict_to_cwd,
        "warnings": warnings,
    }
