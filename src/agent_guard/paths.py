"""Path normalisation and sensitive / read-only path matching."""
from __future__ import annotations

import glob
import os
import re
from fnmatch import fnmatchcase

from .shellparse import ParseError

SENS_COMPONENTS = {".ssh", ".aws", ".gnupg", ".kube", ".azure"}
SENS_SEQUENCES = [(".config", "gcloud"), (".config", "gh"), (".docker", "config.json")]
SENS_NAMES = {".netrc", ".npmrc", ".pypirc", ".git-credentials", ".pgpass", ".envrc"}
SENS_GLOBS = [
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.ppk", "*.keystore",
]  # fmt: skip
SENS_ABSOLUTE = {"/etc/shadow", "/etc/master.passwd", "/etc/sudoers"}
ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist")
# Concrete names used to test whether a shell glob could hit a secret.
_CONCRETE = sorted(SENS_COMPONENTS | SENS_NAMES | {".env", "id_rsa", "id_ed25519", "id_ecdsa"})
_GLOB_CHARS = re.compile(r"[*?\[]")


def home() -> str:
    return os.path.expanduser("~")


def brace_expand(word: str) -> list[str]:
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if not m:
        return [word]
    out: list[str] = []
    for part in m.group(1).split(","):
        out += brace_expand(word[: m.start()] + part + word[m.end() :])
        if len(out) > 64:
            raise ParseError("brace expansion too large")
    return out


def expand(word: str) -> str:
    h = home()
    word = word.replace("${HOME}", h).replace("$HOME", h)
    if word.startswith("~"):
        word = os.path.expanduser(word)
    return word


def absolute(path: str, cwd: str) -> str:
    return os.path.normpath(os.path.join(cwd, path))


def candidates(word: str) -> set[str]:
    """Plausible path fragments inside one argument (--opt=@file, a:b, ...)."""
    out = {word}
    if "=" in word:
        out.add(word.split("=", 1)[1])
    for c in list(out):
        c = c.lstrip("@<>")
        out.add(c)
        if ":" in c:
            out.update(x for x in c.split(":") if x)
    return {c for c in out if c and len(c) <= 4096 and "\n" not in c}


def is_sensitive(path: str, extra=(), cwd: str = "/") -> bool:
    p = path.lower()
    parts = [x for x in p.split("/") if x]
    if p in SENS_ABSOLUTE or any(c in SENS_COMPONENTS for c in parts):
        return True
    for seq in SENS_SEQUENCES:
        k = len(seq)
        if any(tuple(parts[i : i + k]) == seq for i in range(len(parts) - k + 1)):
            return True
    name = parts[-1] if parts else ""
    if match_patterns(path, extra, cwd):
        return True
    if name.endswith(".pub"):
        return False
    if name in SENS_NAMES or name == ".env":
        return True
    if name.startswith(".env.") and not name.endswith(ENV_SAFE_SUFFIXES):
        return True
    return any(fnmatchcase(name, g) for g in SENS_GLOBS)


def match_patterns(path: str, patterns, cwd: str) -> bool:
    p = path.lower()
    for pat in patterns:
        q = absolute(expand(pat), cwd).lower()
        if p == q or p.startswith(q.rstrip("/") + "/") or fnmatchcase(p, q):
            return True
    return False


def glob_may_hit_secret(pattern: str) -> bool:
    for comp in pattern.lower().split("/"):
        if not _GLOB_CHARS.search(comp) or not comp.strip("*?"):
            continue
        for name in _CONCRETE:
            if name.startswith(".") and not comp.startswith("."):
                continue
            if fnmatchcase(name, comp):
                return True
    return False


def check_word(word: str, cwd: str, policy, write: bool = False, extra_ro=()):
    """Return a (code, message) deny tuple if `word` touches a protected path."""
    ro = tuple(policy.read_only_paths) + tuple(extra_ro)
    for raw in brace_expand(word):
        for cand in candidates(raw):
            exp = expand(cand)
            paths = [absolute(exp, cwd)]
            if _GLOB_CHARS.search(exp):
                if glob_may_hit_secret(exp):
                    return ("sensitive_path", "glob may match a credential path")
                paths += [absolute(g, cwd) for g in glob.glob(exp)[:200]]
            paths += [os.path.realpath(p) for p in paths]
            for p in paths:
                if is_sensitive(p, policy.sensitive_paths, cwd):
                    return ("sensitive_path", "access to credential/secret path blocked")
                if write and ro and match_patterns(p, ro, cwd):
                    return ("read_only_path", "path is locked read-only")
    return None
