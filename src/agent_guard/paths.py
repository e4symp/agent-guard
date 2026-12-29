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
MAX_GLOB_MATCHES = 200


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
    word = re.sub(r"\$HOME(?!\w)", lambda _: h, word.replace("${HOME}", h))
    if word.startswith("~"):
        word = os.path.expanduser(word)
    return word


def variants(raw: str) -> set[str]:
    # A symlink followed by ".." changes the parent the kernel will visit.
    # Passing normpath(raw) to realpath first would discard that information.
    try:
        physical = os.path.realpath(raw, strict=True)
    except FileNotFoundError:
        # New output paths may not exist yet. Resolve their existing parents.
        physical = os.path.realpath(raw)
    except (OSError, ValueError) as exc:
        raise ParseError("cannot resolve path safely") from exc
    return {os.path.normpath(raw), physical}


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
    return {c for c in out if c}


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
        for variant in variants(os.path.join(cwd, expand(pat))):
            q = variant.lower()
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


def check_word(word: str, cwd: str, policy, write: bool = False, extra_ro=(), *, file_operand=False):
    """Return a (code, message) deny tuple if `word` touches a protected path."""
    if len(word) > 4096 or "\x00" in word:
        raise ParseError("unsafe path length or character")
    ro = tuple(policy.read_only_paths) + tuple(extra_ro)
    roots = variants(cwd) if policy.restrict_to_cwd and (write or file_operand) else set()

    def inspect(raw_path: str):
        for p in sorted(variants(raw_path)):
            if is_sensitive(p, policy.sensitive_paths, cwd):
                return ("sensitive_path", "access to credential/secret path blocked")
            if write and ro and match_patterns(p, ro, cwd):
                return ("read_only_path", "path is locked read-only")
            if roots and not any(os.path.commonpath([p, root]) == root for root in roots):
                return ("path_escape", "file operand leaves the working directory")
        return None

    for raw in brace_expand(word):
        for cand in sorted(candidates(raw)):
            exp = expand(cand)
            if (write or roots) and "$" in exp:
                raise ParseError("cannot resolve dynamic path")
            # Reject a protected or out-of-scope pattern before listing its directory.
            hit = inspect(os.path.join(cwd, exp))
            if hit:
                return hit
            if _GLOB_CHARS.search(exp):
                if glob_may_hit_secret(exp):
                    return ("sensitive_path", "glob may match a credential path")
                for index, match in enumerate(glob.iglob(exp, root_dir=cwd)):
                    if index >= MAX_GLOB_MATCHES:
                        raise ParseError("too many glob matches")
                    hit = inspect(os.path.join(cwd, match))
                    if hit:
                        return hit
    return None
