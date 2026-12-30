"""Shell command analysis. Produces findings; the engine picks the worst."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import paths, supply_chain
from .shellparse import MAX_DEPTH, ParseError, Segment, parse

LEVEL = {"allow": 0, "ask": 1, "deny": 2}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash"}
KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done", "while", "until"}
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
FILE_OPERANDS = WRITE_ALL | WRITE_DEST | {"cat", "ls", "head", "tail", "wc", "grep", "less", "more", "find"}
SENS_TEXT = re.compile(
    r"\.ssh|\.aws|\.gnupg|\.kube|\.azure|gcloud|id_rsa|id_ed25519|id_ecdsa|\.env\b|"
    r"\.pem\b|\.netrc|\.npmrc|\.pypirc|git-credentials|/etc/shadow",
    re.I,
)
FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{")
_GIT_EXEC_KEYS = {
    "core.fsmonitor", "core.sshcommand", "core.pager", "core.editor",
    "core.askpass", "core.hookspath", "core.gitproxy",
    "core.alternaterefscommand", "diff.external",
}
_GIT_DIR_FLAGS = ("-C", "--git-dir", "--work-tree")
_MAKE_PATH_SHORT = "Cf"
_MAKE_PATH_LONG = ("--directory", "--file", "--makefile")
_PY_VAL_FLAGS = {"-X", "-W", "--check-hash-based-pycs"}
_NODE_VAL_FLAGS = {"--input-type", "--conditions"}
_NODE_PATH_FLAGS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file"}
_PYTEST_VAL_FLAGS = {
    "-k", "-m", "-o", "-W", "-p", "-n", "-s", "--maxfail", "--tb", "--override-ini",
    "--deselect", "--cov", "--cov-report", "--log-level", "--capture", "--color",
    "--asyncio-mode", "--markers",
}
_PYTEST_PATH_FLAGS = {"-c", "--rootdir", "--confcutdir", "--ignore", "--ignore-glob", "--basetemp", "--junitxml"}


def _is_git_exec_config(key: str) -> bool:
    k = key.lower()
    parts = k.split(".")
    if k in _GIT_EXEC_KEYS or parts[0] in ("alias", "filter", "protocol", "pager", "include", "includeif"):
        return True
    if parts[0] == "credential" and parts[-1] == "helper":
        return True
    if parts[0] == "diff" and parts[-1] in ("textconv", "command"):
        return True
    if parts[0] in ("gpg", "man") and parts[-1] in ("program", "cmd"):
        return True
    if parts[0] in ("sequence", "mergetool", "difftool") and parts[-1] in ("editor", "cmd"):
        return True
    return parts[0] == "interactive" and parts[-1] == "difffilter"


def _consume_value(args: list[str], i: int, prefix_len: int) -> tuple[str, int]:
    arg = args[i]
    if len(arg) > prefix_len:
        return arg[prefix_len:], i + 1
    if i + 1 >= len(args):
        raise ParseError("missing option value")
    return args[i + 1], i + 2


def _git_globals(args: list[str]) -> tuple[list[str], list[str], list[Finding], str | None, list[str]]:
    dirs: list[str] = []
    configs: list[str] = []
    out: list[Finding] = []
    i = 0
    while i < len(args):
        a = args[i]
        if "$" in a:
            raise ParseError("cannot resolve git subcommand")
        if a == "--exec-path" or a.startswith("--exec-path="):
            out.append(_deny("untrusted_execution", "git --exec-path override is blocked"))
            i += 1
        elif a == "--config-env" or a.startswith("--config-env="):
            out.append(_deny("untrusted_execution", "git --config-env override is blocked"))
            i += 2 if a == "--config-env" else 1
        elif a.startswith("-c"):
            spec, i = _consume_value(args, i, 2)
            configs.append(spec)
        elif a in _GIT_DIR_FLAGS or a.startswith(("-C", "--git-dir=", "--work-tree=")):
            if a.startswith("--"):
                val, i = _consume_value(args, i, len(a.split("=", 1)[0]) + 1 if "=" in a else len(a))
            else:
                val, i = _consume_value(args, i, 2)
            dirs.append(val)
        elif a == "--namespace":
            _, i = _consume_value(args, i, len(a))
        elif a.startswith("-"):
            i += 1
        else:
            return dirs, configs, out, a.lower(), args[i + 1 :]
    return dirs, configs, out, None, []


def _file_operand_args(name: str, args: list[str]) -> list[str]:
    out: list[str] = []
    if name == "git":
        dirs, _, _, _, _ = _git_globals(args)
        return dirs
    if name == "make":
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                break
            long_name = a.split("=", 1)[0]
            if long_name in _MAKE_PATH_LONG:
                val, i = _consume_value(args, i, len(long_name) + 1 if "=" in a else len(a))
                out.append(val)
            elif a.startswith("-") and not a.startswith("--"):
                j = 1
                while j < len(a):
                    if a[j] in _MAKE_PATH_SHORT:
                        if j + 1 < len(a):
                            out.append(a[j + 1 :])
                            i += 1
                        else:
                            val, i = _consume_value(args, i, len(a))
                            out.append(val)
                        break
                    j += 1
                else:
                    i += 1
            else:
                i += 1
        return out
    if supply_chain.PYTHON.fullmatch(name):
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                if i + 1 < len(args) and args[i + 1] != "-":
                    out.append(args[i + 1])
                break
            if a == "-":
                break
            if a in _PY_VAL_FLAGS:
                i += 2
                continue
            if re.fullmatch(r"-[bBdEhiIOPqRsSuvVx]*c.*", a):
                break
            m = re.fullmatch(r"-[bBdEhiIOPqRsSuvVx]*m(.*)", a)
            if m:
                rest = args[i + 1 :]
                mod = m[1] or (rest.pop(0) if rest else "")
                if mod.lower().removesuffix(".__main__") == "pytest":
                    out.extend(_file_operand_args("pytest", rest))
                break
            if a.startswith("-"):
                i += 1
                continue
            out.append(a)
            break
        return out
    if name in ("node", "nodejs"):
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                if i + 1 < len(args) and args[i + 1] != "-":
                    out.append(args[i + 1])
                break
            if a == "-":
                break
            opt = a.split("=", 1)[0]
            if opt in _NODE_PATH_FLAGS:
                val, i = _consume_value(args, i, len(opt) + 1 if "=" in a else len(a))
                out.append(val)
                continue
            if a.startswith("-r") and len(a) > 2:
                out.append(a[2:])
                i += 1
                continue
            if opt in _NODE_VAL_FLAGS:
                i += 1 if "=" in a else 2
                continue
            if a in ("--eval", "--print") or a.startswith(("--eval=", "--print=")):
                break
            if re.fullmatch(r"-[A-Za-z]*[ep].*", a):
                break
            if a.startswith("-"):
                i += 1
                continue
            out.append(a)
            break
        return out
    if name == "pytest":
        i = 0
        after_dd = False
        while i < len(args):
            a = args[i]
            if not after_dd and a == "--":
                after_dd = True
                i += 1
                continue
            if not after_dd and a.startswith("-"):
                opt = a.split("=", 1)[0]
                if opt in _PYTEST_PATH_FLAGS:
                    val, i = _consume_value(args, i, len(opt) + 1 if "=" in a else len(a))
                    out.append(val)
                    continue
                if a.startswith("-c") and len(a) > 2:
                    out.append(a[2:])
                    i += 1
                    continue
                if opt in _PYTEST_VAL_FLAGS:
                    i += 1 if "=" in a else 2
                    continue
                i += 1
                continue
            out.append(a)
            i += 1
        return out
    return out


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
    homes = {paths.path_key(h) for h in paths.variants(paths.home())}
    return any(
        p == "/" or p in SYSTEM_DIRS or any(p == h or h.startswith(p.rstrip("/") + "/") for h in homes)
        for p in map(paths.path_key, paths.variants(os.path.join(cwd, paths.expand(t))))
    )


def _flags(args: list[str]) -> list[str]:
    return [a for a in args if a.startswith("-") and a != "-"]


def _short(args: list[str], letter: str) -> bool:
    return any(re.match(r"^-[A-Za-z]+$", a) and letter in a for a in args)


_LAUNCHERS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "--unset", "-a", "--argv0"},
    "xargs": {
        "-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a", "-J", "-R", "-S",
        "--max-args", "--max-procs", "--delimiter", "--max-lines", "--max-chars", "--arg-file",
    },
    "nice": {"-n", "--adjustment"},
    "ionice": {"-n", "-c"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "exec": {"-a"},
    "stdbuf": {"-i", "-o", "-e"},
    "time": {"-o", "-f"},
    "command": set(), "builtin": set(), "nohup": set(), "setsid": set(),
    "caffeinate": {"-t", "-w"}, "busybox": set(),
}


def _takes_value(flag: str, options: set[str]) -> bool:
    if flag.startswith("--"):
        return flag in options
    for end, letter in enumerate(flag[1:], 2):
        if "-" + letter in options:
            return end == len(flag)  # -rn 1 consumes a word, -rn1 does not.
    return False


def _strip_wrappers(words: list[str]) -> tuple[list[str], list[Finding], bool]:
    """Return the effective argv and whether xargs can inject runtime data."""
    found: list[Finding] = []
    xargs = False
    i = 0
    for _ in range(16):
        while i < len(words) and (words[i] in KEYWORDS or re.match(r"^[A-Za-z_]\w*=", words[i])):
            if words[i].startswith("HOME="):
                raise ParseError("cannot track HOME reassignment")
            i += 1
        if i == len(words):
            break
        name = os.path.basename(paths.expand(words[i])).lower()
        if name not in _LAUNCHERS:
            break
        if name in ("sudo", "doas"):
            found.append(_ask("privilege_escalation", "privilege escalation needs approval"))
        xargs |= name == "xargs"
        i += 1
        while i < len(words) and words[i].startswith("-"):
            flag = words[i]
            i += 1
            if flag == "--":
                break
            if name == "env" and (
                flag.startswith(("--split-string", "--chdir")) or re.match(r"^-[^-]*[SC]", flag)
            ):
                raise ParseError("unsupported env argument splitting or directory change")
            if _takes_value(flag, _LAUNCHERS[name]):
                if i == len(words):
                    raise ParseError("missing wrapper option value")
                i += 1
        if name == "timeout":
            if i == len(words):
                raise ParseError("missing timeout duration")
            i += 1
        if name == "env":
            while i < len(words) and "=" in words[i]:
                if words[i].startswith("HOME="):
                    raise ParseError("cannot track HOME reassignment")
                i += 1
            if i == len(words):
                found.append(_ask("env_dump", "dumping environment may expose secrets"))
        if name == "xargs" and i == len(words):
            found.append(_ask("xargs_input", "xargs may inject runtime arguments"))
    else:
        raise ParseError("too many command wrappers")
    return words[i:], found, xargs


def _download_targets(name: str, args: list[str]):
    """Find output filenames in short, combined and long options."""
    short, long = (("o", ("--output", "--output-dir")) if name == "curl"
                   else ("OP", ("--output-document", "--directory-prefix")))
    it = iter(args)
    for arg in it:
        if arg == "--":
            break
        if arg.partition("=")[0] in long and "=" in arg:
            yield arg.partition("=")[2]
        elif arg in long:
            yield next(it, "")
        elif arg.startswith("-") and not arg.startswith("--"):
            for index, letter in enumerate(arg):
                if letter in short:
                    yield arg[index + 1 :] or next(it, "")
                    break


def _shell_code(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        flag = args[i]
        if flag in ("-", "--") or not flag.startswith(("-", "+")):
            break
        if flag in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 2
            continue
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", flag):
            if i + 1 == len(args):
                raise ParseError("missing shell command string")
            return args[i + 1]
        i += 1
    return None


def _git(args: list[str], chain: supply_chain.Chain, hosts: frozenset[str]) -> list[Finding]:
    _, configs, out, sub, rest = _git_globals(args)
    for spec in configs:
        key, sep, _ = spec.partition("=")
        if not sep or not key or any(ch.isspace() or ch == "$" for ch in key):
            raise ParseError("invalid git -c config")
        if _is_git_exec_config(key):
            out.append(_deny("untrusted_execution", f"git -c '{key}' override is blocked"))
    if sub is None:
        return out
    if sub == "clone":
        has_globals = bool(configs or args[: len(args) - len(rest) - 1])
        chain.clone([] if has_globals else rest, hosts)
        out.append(_ask("remote_download", "review the clone source and destination"))
    elif sub == "push":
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


def _analyze_segment(
    seg: Segment, ctx, depth: int, chain: supply_chain.Chain,
) -> tuple[str | None, list[Finding]]:
    policy, cwd = ctx.policy, ctx.cwd
    if seg.piped and seg.words and seg.words[0] in ("if", "while", "until", "for", "case"):
        raise ParseError("unsupported conditional pipeline")
    argv, found, xargs = _strip_wrappers(seg.words)
    name_raw = paths.expand(argv[0]) if argv else ""
    name = os.path.basename(name_raw).lower()
    first_arg = len(seg.words) - len(argv) + 1
    for index, word in enumerate(seg.words):
        operand = name in FILE_OPERANDS and index >= first_arg
        hit = paths.check_word(word, cwd, policy, file_operand=operand)
        if hit:
            found.append(_deny(*hit))
    for op, target in seg.redirects:
        write = op not in ("<", "<&")
        hit = paths.check_word(target, cwd, policy, write=write, extra_ro=ctx.extra_ro, file_operand=True)
        if hit:
            found.append(_deny(*hit))
        if write and re.match(r"^/dev/(sd|hd|nvme|disk|rdisk)", paths.expand(target)):
            found.append(_deny("raw_device_write", "redirect to raw block device"))

    if not argv:
        return None, found
    if not name_raw or any(c in name_raw for c in "$`*?[{}()"):
        return None, found + [_deny("dynamic_command", "command name cannot be resolved statically")]
    args = argv[1:]
    for p in _file_operand_args(name, args):
        hit = paths.check_word(p, cwd, policy, file_operand=True)
        if hit:
            found.append(_deny(*hit))
    if name in ("export", "unset") and any(a.split("=", 1)[0] == "HOME" for a in args):
        raise ParseError("cannot track HOME reassignment")
    norm = " ".join([name] + args)

    interpreter = name in INTERPRETERS or bool(supply_chain.PYTHON.fullmatch(name))
    shell = name in SHELLS or name in ("eval", "source", ".")
    if shell or interpreter:
        if seg.piped or xargs:
            found.append(_deny("pipe_to_shell", "piping data into a shell or interpreter"))
        if seg.process_input or any(op in ("<", "<&", "<>") for op, _ in seg.redirects):
            found.append(_deny("redirect_to_shell", "redirected or substituted interpreter input"))
        if any("$(...)" in a for a in args):
            found.append(_deny("dynamic_code", "interpreter input contains a command substitution"))

    review = chain.observe(name_raw, name, args, policy.trusted_download_hosts, interpreter=interpreter)
    if review:
        found.append(_ask(*review))

    # --- write-lock checks (read-only paths) ---
    if name in WRITE_ALL or name in WRITE_DEST or (
        name in ("sed", "perl", "gsed") and (_short(args, "i") or "--in-place" in args or any(a.startswith("-i") for a in args))
    ):
        targets = [a for a in args if not a.startswith("-")]
        if name in WRITE_DEST:
            targets = targets[-1:]
            for k, a in enumerate(args):
                if a in ("-t", "--target-directory") and k + 1 < len(args):
                    targets.append(args[k + 1])
                elif a.startswith("--target-directory="):
                    targets.append(a.split("=", 1)[1])
                elif a.startswith("-t") and len(a) > 2:
                    targets.append(a[2:])
        for t in targets:
            hit = paths.check_word(t, cwd, policy, write=True, extra_ro=ctx.extra_ro)
            if hit:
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
        found.extend(_git(args, chain, policy.trusted_download_hosts))
    elif name in ("curl", "wget"):
        for target in _download_targets(name, args):
            if not target:
                raise ParseError("missing download output filename")
            hit = paths.check_word(target, cwd, policy, write=True, extra_ro=ctx.extra_ro)
            if hit:
                found.append(_deny(*hit))
        if any(re.match(r"^(-d|-F|-T|--data.*|--form.*|--upload-file|--post-.*|-X)$", a) or re.match(r"^-[dFT]", a) for a in args):
            found.append(_ask("network_upload", "outbound upload needs approval"))
    elif name in ("nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp", "ssh"):
        found.append(_ask("network_transfer", "network transfer/login needs approval"))
    elif name in ("printenv", "set") and not args:
        found.append(_ask("env_dump", "dumping environment may expose secrets"))
    elif name == "eval":
        found.extend(_analyze(" ".join(args), ctx, depth + 1, chain))
    elif name in ("source", "."):
        found.append(_ask("opaque_script", "sourcing a script cannot be analysed"))
    elif name in SHELLS:
        code = _shell_code(args)
        if code is not None:
            found.extend(_analyze(code, ctx, depth + 1, chain))
        else:
            chain.launched = True
            found.append(_ask("opaque_script", "shell script cannot be analysed"))
    elif interpreter:
        inline = [a for a in args if a in INLINE_FLAGS or re.match(r"^-[A-Za-z]*[ce]$", a)]
        if inline:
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
    if xargs:
        found.append(_ask("xargs_input", "xargs may inject runtime arguments"))
    return name, found


def analyze(command: str, ctx, depth: int = 0) -> list[Finding]:
    chain = supply_chain.Chain()
    findings = _analyze(command, ctx, depth, chain)
    blocked = chain.blocked()
    if blocked:
        findings.append(_deny(*blocked))
    return findings


def _analyze(command: str, ctx, depth: int, chain: supply_chain.Chain) -> list[Finding]:
    if depth > MAX_DEPTH:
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
            name, found = _analyze_segment(seg, ctx, depth, chain)
        except ParseError as exc:
            return [_deny("parse_error", f"cannot parse command safely: {exc}")]
        findings.extend(found)
        if name is None:
            continue
        if name in ("cd", "pushd", "popd") and (depth or len(segments) > 1):
            return [_deny("parse_error", "cannot track working directory changes across commands")]
        if name in policy.allow_commands or policy.default_action == "allow":
            continue
        findings.append(
            Finding(policy.default_action, "default_action", f"command '{name}' not explicitly allowed")
        )
    return findings
