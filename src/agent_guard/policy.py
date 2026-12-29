"""Policy loading and strict validation. Any problem raises PolicyError."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ACTIONS = ("allow", "ask", "deny")
MAX_POLICY_BYTES = 1_000_000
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


class PolicyError(Exception):
    pass


def strict_json(text: str) -> object:
    """Reject duplicate keys before one spelling can silently replace another."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_number(_):
        raise ValueError("invalid JSON number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)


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
        text = p.read_bytes().decode("utf-8")
    except PolicyError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy: {type(exc).__name__}") from None
    try:
        data = strict_json(text)
    except ValueError as exc:
        raise PolicyError(f"invalid JSON: {exc}") from None
    return from_dict(data, source=str(p.resolve()))
