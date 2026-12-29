"""Supply-chain checks on tokenized argv. No downloads, DNS or package lookups."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .shellparse import ParseError

PYTHON = re.compile(r"python(?:\d+(?:\.\d+)*)?")
PIP = re.compile(r"pip(?:\d+(?:\.\d+)*)?")
VCS = re.compile(r"(?:git|hg|svn|bzr)\+(?:https?|ssh|git|file):", re.I)
REMOTE = re.compile(r"https?://", re.I)
HTTPS_URL = re.compile(r"https://([a-z0-9.-]+)(?:[/?#][^\s\\]*)?", re.I | re.ASCII)
RUNNERS = {"npx", "uvx", "bunx", "pnpx"}
EXEC_SUBCOMMANDS = {
    "npm": {"exec", "x"},
    "pnpm": {"dlx"},
    "yarn": {"dlx"},
    "pipx": {"run", "runpip"},
    "uv": {"run"},
}


def _entry_point(name: str, args: list[str]) -> tuple[str, list[str]]:
    """Normalize versioned Python launchers, combined flags and -m modules."""
    if PYTHON.fullmatch(name):
        i = 0
        while i < len(args):
            flag = args[i]
            if not flag.startswith("-") or flag in ("-", "--", "-c"):
                break
            if flag in ("-X", "-W", "--check-hash-based-pycs"):
                i += 2
                continue
            match = re.fullmatch(r"-[bBdEhiIOPqRsSuvVx]*m(.*)", flag)
            if match:
                rest = args[i + 1 :]
                module = match[1] or (rest.pop(0) if rest else "")
                if not module or any(c in module for c in "$*?[{}"):
                    raise ParseError("cannot resolve Python module")
                return module.lower().removesuffix(".__main__"), rest
            i += 1
    return name, args


def package_review(name: str, args: list[str]) -> tuple[str, str] | None:
    """A version string alone cannot attest to the code a runner will execute."""
    tool, argv = _entry_point(name, args)
    words = {word.lower() for word in argv}
    if (tool in EXEC_SUBCOMMANDS or PIP.fullmatch(tool)) and any("$" in a for a in argv):
        return "package_runner", "dynamic package arguments need approval"
    if tool in RUNNERS or words.intersection(EXEC_SUBCOMMANDS.get(tool, ())):
        return "package_runner", "on-demand package execution needs approval"
    if (PIP.fullmatch(tool) or (tool == "uv" and "pip" in words)) and "install" in words:
        if any(VCS.search(word) for word in argv):
            return "vcs_install", "installing a package from version control needs approval"
        return "package_install", "package installation can execute build code"
    if tool in ("claude", "codex", "gemini") and "mcp" in words and "add" in words:
        return "mcp_registration", "registering an MCP server needs approval"
    return None


def trusted_url(arg: str, hosts: frozenset[str]) -> bool:
    match = HTTPS_URL.fullmatch(arg)
    return bool(match and match[1].lower() in hosts)


def _trusted_fetch(name: str, args: list[str], hosts: frozenset[str]) -> bool:
    """Recognize only one literal HTTPS origin and a small set of inert options.

    Any ambiguous option, implicit scheme, redirect flag, extra URL, port,
    userinfo or computed authority forfeits the exception. It can only yield ask.
    """
    if not hosts:
        return False
    output = ("-o", "--output") if name == "curl" else ("-O", "--output-document")
    flags = r"-[fsS]+" if name == "curl" else r"-q+"
    seen = False
    it = iter(args)
    for arg in it:
        if arg in output:
            if not next(it, None):
                return False
        elif re.fullmatch(flags, arg):
            continue
        else:
            if seen or not trusted_url(arg, hosts):
                return False
            seen = True
    return seen


def _decodes(name: str, args: list[str]) -> bool:
    if name in ("base64", "base32", "basenc"):
        return "--decode" in args or any(re.fullmatch(r"-[A-Za-z]*[dD][A-Za-z]*", a) for a in args)
    if name == "xxd":
        return any(re.fullmatch(r"-[A-Za-z]*r[A-Za-z]*", a) for a in args)
    return name == "openssl" and "-d" in args and bool({"base64", "-base64", "-a"}.intersection(args))


@dataclass
class Chain:
    """Evidence shared by nested commands in ONE request, never across calls."""

    untrusted: bool = False
    decoded: bool = False
    launched: bool = False

    def clone(self, args: list[str], hosts: frozenset[str]) -> None:
        # Only the simple "clone HTTPS_URL [directory]" form is eligible.
        self.untrusted |= not (
            len(args) in (1, 2) and trusted_url(args[0], hosts)
            and (len(args) == 1 or not args[1].startswith("-") and ":" not in args[1])
        )

    def observe(self, raw: str, name: str, args: list[str], hosts: frozenset[str],
                *, interpreter: bool) -> tuple[str, str] | None:
        if name in ("curl", "wget"):
            self.untrusted |= not _trusted_fetch(name, args, hosts)
            return "remote_download", "review the download source and destination"
        if _decodes(name, args):
            self.decoded = True

        review = package_review(name, args)
        launches = (
            interpreter or review is not None or name in ("source", ".", "eval", "make", "install")
            or (name == "chmod" and any("x" in a or a.isdecimal() for a in args))
            or "/" in raw or name.endswith((".sh", ".py", ".js", ".mjs"))
        )
        if launches:
            self.launched = True
            if name in ("deno", "bun", "node", "nodejs") or (name == "uv" and "run" in args):
                urls = [a for a in args if REMOTE.search(a)]
                if urls:
                    self.untrusted |= len(urls) != 1 or not trusted_url(urls[0], hosts)
                    return "remote_script", "remote script execution needs approval"
        return review

    def blocked(self) -> tuple[str, str] | None:
        if self.launched and self.untrusted:
            return "untrusted_execution", "untrusted download and script execution in one request"
        if self.launched and self.decoded:
            return "decoded_execution", "decoding and executing data in one request"
        return None
