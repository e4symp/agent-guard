"""Shell command analysis. Produces findings; the engine picks the worst."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import paths
from .shellparse import ParseError, Segment, parse

LEVEL = {"allow": 0, "ask": 1, "deny": 2}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash"}
KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "time"}
INTERPRETERS = {"python", "python3", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "osascript", "lua"}
INLINE_FLAGS = {"-c", "-e", "-p", "-r", "--eval", "--command", "-pe", "-ne", "-E"}
SYSTEM_DIRS = {
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/dev", "/opt",
    "/system", "/library", "/applications", "/users", "/home", "/root", "/private",
    "/sys", "/proc", "/volumes",
}  # fmt: skip
WRITE_ALL = {"rm", "rmdir", "unlink", "mv", "tee", "touch", "truncate", "chmod", "chown",
             "chgrp", "mkdir", "shred", "patch"}  # fmt: skip
WRITE_DEST = {"cp", "install", "ln", "rsync"}
SENS_TEXT = re.compile(
    r"\.ssh|\.aws|\.gnupg|\.kube|\.azure|gcloud|id_rsa|id_ed25519|id_ecdsa|\.env\b|"
    r"\.pem\b|\.netrc|\.npmrc|\.pypirc|git-credentials|/etc/shadow",
    re.I,
)
FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{")
REDIRECT = re.compile(r"^(\d*)(>>|>\||>|<)(&?)(.*)$")


@dataclass
class Finding:
    level: str
    code: str
    reason: str


def _deny(code: str, reason: str) -> Finding:
    return Finding("deny", code, reason)


def _ask(code: str, reason: str) -> Finding:
    return Finding("ask", code, reason)


def _is_root_like(target: str, cwd: str) -> bool:
    t = target.strip()
    if t == ".*":
        return True
    for suffix in ("/*", "/.*"):
        if t.endswith(suffix):
            t = t[: -len(suffix)] or "/"
    p = paths.absolute(paths.expand(t), cwd)
    h = os.path.normpath(paths.home())
    return p == "/" or p == h or p.lower() in SYSTEM_DIRS or h.startswith(p.rstrip("/") + "/")


def _flags(args: list[str]) -> list[str]:
    return [a for a in args if a.startswith("-") and a != "-"]


def _short(args: list[str], letter: str) -> bool:
    return any(re.match(r"^-[A-Za-z]+$", a) and letter in a for a in args)


def _strip_wrappers(words: list[str]) -> tuple[list[str], list[Finding]]:
    """Remove env assignments, keywords and launcher wrappers (sudo, env, ...)."""
    found: list[Finding] = []
    words = list(words)
    for _ in range(16):
        while words and (words[0] in KEYWORDS or re.match(r"^[A-Za-z_]\w*=", words[0])):
            words = words[1:]
        if not words:
            break
        name = os.path.basename(paths.expand(words[0])).lower()
        rest = words[1:]
        if name in ("sudo", "doas"):
            found.append(_ask("privilege_escalation", "privilege escalation needs approval"))
            skip = {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D"}
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in skip else rest[1:]
        elif name == "env":
            while rest and (rest[0].startswith("-") or "=" in rest[0]):
                rest = rest[2:] if rest[0] in ("-u", "-C", "-S") else rest[1:]
            if not rest:
                found.append(_ask("env_dump", "dumping environment may expose secrets"))
        elif name in ("command", "builtin", "exec", "nohup", "setsid", "caffeinate", "stdbuf", "time"):
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
        elif name in ("nice", "ionice"):
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-n", "-c") else rest[1:]
        elif name == "timeout":
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-s", "-k") else rest[1:]
            rest = rest[1:]
        elif name == "xargs":
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-I", "-n", "-P", "-d", "-L", "-s", "-E") else rest[1:]
        else:
            return words, found
        words = rest
    return words, found


def _git(args: list[str]) -> list[Finding]:
    i, sub = 0, None
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            sub = a.lower()
            break
    if sub is None:
        return []
    rest = args[i + 1 :]
    out: list[Finding] = []
    if sub == "push":
        force = any(
            a in ("--force", "--mirror", "--delete", "--force-if-includes")
            or a.startswith("--force-with-lease")
            or re.match(r"^-[A-Za-z]*[fd][A-Za-z]*$", a)
            or (not a.startswith("-") and (a.startswith("+") or a.startswith(":")))
            for a in rest
        )
        if force:
            out.append(_deny("force_push", "force-push / remote ref deletion is blocked"))
        else:
            out.append(_ask("git_push", "git push needs approval"))
    elif sub == "reset" and "--hard" in rest:
        out.append(_ask("git_reset_hard", "git reset --hard discards work"))
    elif sub == "clean" and (_short(rest, "f") or "--force" in rest):
        out.append(_ask("git_clean", "git clean deletes untracked files"))
    elif sub == "branch" and ("-D" in rest or ("--delete" in rest and "--force" in rest)):
        out.append(_ask("git_branch_delete", "forced branch deletion"))
    elif sub in ("filter-branch", "filter-repo", "reflog") or (sub == "stash" and rest[:1] in (["drop"], ["clear"])):
        out.append(_ask("git_history_rewrite", "history-destroying git operation"))
    elif sub in ("checkout", "restore") and "." in rest:
        out.append(_ask("git_discard", "discarding working-tree changes"))
    return out


def _analyze_segment(seg: Segment, ctx, depth: int) -> tuple[str | None, list[Finding]]:
    policy, cwd = ctx.policy, ctx.cwd
    words, found = _strip_wrappers(seg.words)
    if not words:
        return None, found

    # redirects: collect targets, remove from argv
    argv: list[str] = []
    redirects: list[tuple[str, str]] = []
    i = 0
    while i < len(words):
        m = REDIRECT.match(words[i])
        if m and not m.group(3):
            target = m.group(4)
            if not target and i + 1 < len(words):
                i += 1
                target = words[i]
            redirects.append((m.group(2), target))
        elif not m:
            argv.append(words[i])
        i += 1
    if not argv:
        argv = words[:1]

    name_raw = paths.expand(argv[0])
    if "$" in name_raw or "`" in name_raw:
        return None, found + [_deny("dynamic_command", "command name cannot be resolved statically")]
    name = os.path.basename(name_raw).lower()
    args = argv[1:]
    norm = " ".join([name] + args)

    for op, target in redirects:
        hit = paths.check_word(target, cwd, policy, write=op != "<", extra_ro=ctx.extra_ro)
        if hit:
            found.append(_deny(*hit))
        if op != "<" and re.match(r"^/dev/(sd|hd|nvme|disk|rdisk)", paths.expand(target)):
            found.append(_deny("raw_device_write", "redirect to raw block device"))

    for w in args:
        hit = paths.check_word(w, cwd, policy)
        if hit:
            found.append(_deny(*hit))

    # --- write-lock checks (read-only paths) ---
    if name in WRITE_ALL or name in WRITE_DEST or (
        name in ("sed", "perl", "gsed") and (_short(args, "i") or "--in-place" in args or any(a.startswith("-i") for a in args))
    ):
        targets = [a for a in args if not a.startswith("-")]
        if name in WRITE_DEST:
            for k, a in enumerate(args):
                if a in ("-t", "--target-directory") and k + 1 < len(args):
                    targets = [args[k + 1]] + targets[-1:]
            targets = targets[-1:] if "-t" not in args else targets
        for t in targets:
            hit = paths.check_word(t, cwd, policy, write=True, extra_ro=ctx.extra_ro)
            if hit and hit[0] == "read_only_path":
                found.append(_deny(*hit))
    if name == "dd":
        for a in args:
            if a.startswith("of="):
                if a[3:].startswith("/dev/"):
                    found.append(_deny("raw_device_write", "dd to a device node"))
                hit = paths.check_word(a[3:], cwd, policy, write=True, extra_ro=ctx.extra_ro)
                if hit:
                    found.append(_deny(*hit))

    # --- destructive commands ---
    if name in ("rm", "rmdir", "unlink", "shred"):
        recursive = _short(args, "r") or _short(args, "R") or "--recursive" in args
        if "--no-preserve-root" in args:
            found.append(_deny("destructive_fs", "rm --no-preserve-root"))
        targets = [a for a in args if not a.startswith("-")]
        if recursive and any(_is_root_like(t, cwd) for t in targets):
            found.append(_deny("destructive_fs", "recursive delete of root/home/system directory"))
        elif recursive or name == "shred":
            found.append(_ask("recursive_delete", "recursive/irreversible delete needs approval"))
    elif name.startswith("mkfs") or name in ("wipefs", "fdisk", "parted", "sfdisk", "format"):
        found.append(_deny("destructive_fs", "disk formatting/partitioning command"))
    elif name == "diskutil" and re.search(r"erase|partition|zero|secure", norm):
        found.append(_deny("destructive_fs", "diskutil erase/partition"))
    elif name == "dd" and any(a.startswith("of=/dev/") for a in args):
        pass
    elif name in ("shutdown", "reboot", "halt", "poweroff"):
        found.append(_deny("system_power", "system shutdown/reboot blocked"))
    elif name in ("chmod", "chown", "chgrp"):
        if (_short(args, "R") or "--recursive" in args) and any(
            _is_root_like(t, cwd) for t in args if not t.startswith("-")
        ):
            found.append(_deny("destructive_fs", "recursive permission change on root/home"))
    elif name == "find":
        if "-delete" in args or ("-exec" in args and "rm" in " ".join(args)):
            start = args[0] if args and not args[0].startswith("-") else "."
            if _is_root_like(start, cwd):
                found.append(_deny("destructive_fs", "find -delete on root/home"))
            else:
                found.append(_ask("recursive_delete", "find -delete needs approval"))
    elif name == "git":
        found.extend(_git(args))
    elif name in ("curl", "wget"):
        if any(re.match(r"^(-d|-F|-T|--data.*|--form.*|--upload-file|--post-.*|-X)$", a) or re.match(r"^-[dFT]", a) for a in args):
            found.append(_ask("network_upload", "outbound upload needs approval"))
    elif name in ("nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp", "ssh"):
        found.append(_ask("network_transfer", "network transfer/login needs approval"))
    elif name in ("printenv", "set") and not args:
        found.append(_ask("env_dump", "dumping environment may expose secrets"))
    elif name in ("eval",):
        found.extend(analyze(" ".join(args), ctx, depth + 1))
    elif name in ("source", "."):
        found.append(_ask("opaque_script", "sourcing a script cannot be analysed"))
    elif name in SHELLS:
        code = None
        for k, a in enumerate(args):
            if re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a) and k + 1 < len(args):
                code = args[k + 1]
                break
        if code is not None:
            found.extend(analyze(code, ctx, depth + 1))
        elif seg.piped:
            found.append(_deny("pipe_to_shell", "piping data into a shell interpreter"))
        else:
            found.append(_ask("opaque_script", "shell script cannot be analysed"))
    elif name in INTERPRETERS or re.match(r"^python[\d.]+$", name):
        inline = [a for a in args if a in INLINE_FLAGS or re.match(r"^-[A-Za-z]*[ce]$", a)]
        if seg.piped and not [a for a in args if not a.startswith("-")] and not inline:
            found.append(_deny("pipe_to_shell", "piping data into an interpreter"))
        elif inline:
            blob = " ".join(args)
            if SENS_TEXT.search(blob):
                found.append(_deny("sensitive_path", "inline code references credential paths"))
            else:
                found.append(_ask("inline_code", "inline interpreter code needs approval"))

    for rx in policy.deny_commands:
        if rx.search(norm):
            found.append(_deny("policy_deny_rule", f"matched deny rule: {rx.pattern}"))
    for rx in policy.ask_commands:
        if rx.search(norm):
            found.append(_ask("policy_ask_rule", f"matched ask rule: {rx.pattern}"))
    return name, found


def analyze(command: str, ctx, depth: int = 0) -> list[Finding]:
    if depth > 8:
        return [_deny("parse_error", "command nesting too deep")]
    if not command.strip():
        return [_deny("empty_command", "empty command")]
    if FORK_BOMB.search(command):
        return [_deny("fork_bomb", "fork bomb pattern")]
    try:
        segments = parse(command)
    except ParseError as exc:
        return [_deny("parse_error", f"cannot parse command safely: {exc}")]
    if not segments:
        return [_deny("empty_command", "empty command")]
    policy = ctx.policy
    findings: list[Finding] = []
    for seg in segments:
        try:
            name, found = _analyze_segment(seg, ctx, depth)
        except ParseError as exc:
            return [_deny("parse_error", f"cannot parse command safely: {exc}")]
        findings.extend(found)
        if name is None:
            continue
        if name in policy.allow_commands or policy.default_action == "allow":
            continue
        findings.append(
            Finding(policy.default_action, "default_action", f"command '{name}' not explicitly allowed")
        )
    return findings
