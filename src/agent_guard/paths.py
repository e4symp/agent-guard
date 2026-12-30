"""Path normalisation and sensitive / read-only path matching."""
from __future__ import annotations

import glob
import os
import re
import unicodedata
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
_HOME_VAR = re.compile(r"\$(?:HOME(?!\w)|\{HOME\})")


def path_key(path: str) -> str:
    """Conservative equivalence for blocking only, never a grant of access."""
    return unicodedata.normalize("NFC", path.casefold())


def home() -> str:
    value = os.environ.get("HOME", "")
    if not os.path.isabs(value):
        raise ParseError("missing or relative HOME")
    return value


def brace_expand(word: str) -> list[str]:
    pending = [word]
    out: list[str] = []
    while pending:
        word = pending.pop()
        m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
        if not m:
            out.append(word)
            continue
        parts = m.group(1).split(",")
        if len(out) + len(pending) + len(parts) > 64:
            raise ParseError("brace expansion too large")
        pending.extend(word[:m.start()] + part + word[m.end():] for part in reversed(parts))
    return out


def expand(word: str) -> str:
    if word.startswith("~") and word != "~" and not word.startswith("~/"):
        # Named accounts and shell directory stacks depend on host state.
        raise ParseError("unsupported home reference")
    expanded = _HOME_VAR.sub(lambda _: home(), word)
    if word.startswith("~"):
        return home().rstrip("/") + expanded[1:] or "/"
    return expanded


def _resolve(raw: str) -> tuple[str, str]:
    # A symlink followed by ".." changes the parent the kernel will visit.
    # Passing normpath(raw) to realpath first would discard that information.
    try:
        physical = os.path.realpath(raw, strict=getattr(os.path, "ALLOW_MISSING", True))
    except FileNotFoundError:
        # Compatibility with Python versions predating ALLOW_MISSING.
        physical = os.path.realpath(raw)
    except (OSError, ValueError) as exc:
        raise ParseError("cannot resolve path safely") from exc
    return os.path.normpath(raw), physical


def variants(raw: str) -> set[str]:
    return set(_resolve(raw))


def _within(path: str, root: str) -> bool:
    prefix = os.path.commonpath([path, root])
    if prefix == root:
        return True
    # Case or normalization changes only count when the directory really is
    # the same object. Case-sensitive siblings must stay separate.
    ancestor = "/".join(path.split("/")[:root.count("/") + 1])
    try:
        return path_key(ancestor) == path_key(root) and os.path.samefile(ancestor, root)
    except OSError:
        return False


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
    p = path_key(path)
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
    p = path_key(path)
    for pat in patterns:
        expanded = expand(pat)
        for variant in variants(os.path.join(cwd, expanded)):
            q = path_key(variant)
            if p == q or p.startswith(q.rstrip("/") + "/") or fnmatchcase(p, q):
                return True
        if not os.path.isabs(expanded) and _GLOB_CHARS.search(cwd) and _GLOB_CHARS.search(expanded):
            # Metacharacters in the host's cwd are literal, even in a glob rule.
            suffix = os.path.normpath(expanded)
            for root in variants(cwd):
                if fnmatchcase(p, os.path.join(glob.escape(path_key(root)), path_key(suffix))):
                    return True
    return False


def glob_may_hit_secret(pattern: str) -> bool:
    for comp in path_key(pattern).split("/"):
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
    roots = _resolve(cwd) if policy.restrict_to_cwd and (write or file_operand) else None

    def inspect(raw_path: str):
        lexical, physical = _resolve(raw_path)
        for p in sorted({lexical, physical}):
            if is_sensitive(p, policy.sensitive_paths, cwd):
                return ("sensitive_path", "access to credential/secret path blocked")
            if write and ro and match_patterns(p, ro, cwd):
                return ("read_only_path", "path is locked read-only")
        if roots and (not _within(physical, roots[1]) or not any(_within(lexical, root) for root in roots)):
            return ("path_escape", "file operand leaves the working directory")
        return None

    for raw in brace_expand(word):
        for cand in sorted(candidates(raw)):
            exp = expand(cand)
            if (write or file_operand) and "$" in exp:
                return ("parse_error", "cannot resolve dynamic path")
            if exp != cand:
                # Quote removal can leave a literal spelling such as '~/file'.
                hit = inspect(os.path.join(cwd, cand))
                if hit:
                    return hit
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
