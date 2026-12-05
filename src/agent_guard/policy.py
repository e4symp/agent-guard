"""Policy loading and strict validation. Any problem raises PolicyError."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ACTIONS = ("allow", "ask", "deny")
MAX_POLICY_BYTES = 1_000_000
_LIST_FIELDS = (
    "allow_tools",
    "allow_commands",
    "deny_commands",
    "ask_commands",
    "sensitive_paths",
    "read_only_paths",
)
_KNOWN = {"version", "default_action", *_LIST_FIELDS}


class PolicyError(Exception):
    pass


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


def _str_list(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
        raise PolicyError(f"'{key}' must be a list of non-empty strings")
    return value


def from_dict(data: object, source: str | None = None) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    unknown = sorted(set(data) - _KNOWN)
    if unknown:
        raise PolicyError(f"unknown policy field(s): {', '.join(unknown)}")
    if data.get("version", 1) != 1:
        raise PolicyError("unsupported policy version")
    default = data.get("default_action", "deny")
    if default not in ACTIONS:
        raise PolicyError("'default_action' must be allow, ask or deny")
    lists = {k: _str_list(data, k) for k in _LIST_FIELDS}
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
        source=source,
    )


def load(path: str | Path) -> Policy:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("policy file too large")
        text = p.read_bytes().decode("utf-8")
    except PolicyError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise PolicyError(f"invalid JSON: {exc}") from None
    return from_dict(data, source=str(p.resolve()))
