"""Conservative shell tokenizer. Never execute or expand a command.

Operators are recognized before quote removal, so redirections, substitutions
and literal text stay distinct. Unsupported syntax raises ParseError.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_LEN = 20_000
MAX_DEPTH = 8
MAX_SEGMENTS = 200


class ParseError(ValueError):
    pass


@dataclass
class Segment:
    words: list[str] = field(default_factory=list)
    piped: bool = False
    redirects: list[tuple[str, str]] = field(default_factory=list)
    process_input: bool = False


def _match_group(s: str, i: int) -> int:
    opening = s[i]
    closing = ")" if opening == "(" else "}"
    depth, q, j = 0, None, i
    while j < len(s):
        c = s[j]
        if q == "'":
            if c == "'":
                q = None
        elif q == '"':
            if c == "\\":
                j += 1
            elif c == '"':
                q = None
        elif c == "\\":
            j += 1
        elif c in "'\"":
            q = c
        elif c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ParseError("unbalanced group")


def parse(cmd: str, _depth: int = 0, *, _piped: bool = False) -> list[Segment]:
    if not isinstance(cmd, str):
        raise ParseError("command must be a string")
    if len(cmd) > MAX_LEN:
        raise ParseError("command too long")
    if _depth > MAX_DEPTH:
        raise ParseError("nesting too deep")
    if "\x00" in cmd:
        raise ParseError("NUL byte in command")

    segs: list[Segment] = []
    seg = Segment(piped=_piped)
    cur: list[str] = []
    has = grouped = pending = False
    quote = redirect = None
    n = len(cmd)
    i = 0

    def end_word() -> None:
        nonlocal cur, has, redirect
        if has:
            word = "".join(cur)
            if redirect:
                if not word:
                    raise ParseError("empty redirection target")
                if redirect not in ("<&", ">&") or not (word.isdecimal() or word == "-"):
                    seg.redirects.append((redirect, word))
                redirect = None
            elif grouped:
                raise ParseError("unexpected word after group")
            else:
                seg.words.append(word)
        cur, has = [], False

    def end_seg(op: str) -> None:
        nonlocal seg, grouped, pending
        end_word()
        if redirect:
            raise ParseError("missing redirection target")
        if seg.words or seg.redirects:
            segs.append(seg)
        elif not grouped:
            if op == "\n":
                return  # A line break after a pipe does not break the pipe.
            if op in ("|", "&&", "||") or pending:
                raise ParseError("missing command")
        seg = Segment(piped=_piped or op == "|")
        grouped = False
        pending = op in ("|", "&&", "||")

    def nested(body: str, piped: bool = False) -> None:
        parts = parse(body, _depth + 1, _piped=piped)
        if not parts:
            raise ParseError("empty substitution or group")
        segs.extend(parts)

    while i < n:
        c = cmd[i]
        pair = cmd[i : i + 2]
        if quote == "'":
            if c == "'":
                quote = None
            else:
                cur.append(c)
            i += 1
            continue
        if c == "\\":
            if i + 1 == n:
                raise ParseError("trailing escape")
            nxt = cmd[i + 1]
            if nxt != "\n":
                cur.append(c + nxt if quote == '"' and nxt not in '"\\$`' else nxt)
                has = True
            i += 2
            continue
        if c == "`":
            j = i + 1
            while j < n and cmd[j] != "`":
                j += 1 if cmd[j] != "\\" else 2
            if j >= n:
                raise ParseError("unterminated backtick")
            nested(cmd[i + 1 : j].replace("\\`", "`"))
            cur.append("$(...)")
            has = True
            i = j + 1
            continue
        if pair == "$(" or (not quote and pair in ("<(", ">(")):
            j = _match_group(cmd, i + 1)
            nested(cmd[i + 2 : j], piped=c == ">")
            if c == "<":
                seg.process_input = True
            cur.append(c + "(...)")
            has = True
            i = j + 1
            continue
        if pair == "${":
            j = cmd.find("}", i)
            if j < 0 or any(ch in cmd[i + 2 : j] for ch in "$`{("):
                raise ParseError("unsupported parameter expansion")
            cur.append(cmd[i : j + 1])
            has = True
            i = j + 1
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
            has = True
        elif quote == '"':
            cur.append(c)
        elif c == "'":
            quote = "'"
            has = True
        elif pair in ("$'", '$"'):
            raise ParseError("unsupported dollar quoting")
        elif c == "#" and not has:
            j = cmd.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c in " \t\r":
            end_word()
        elif c in "<>" or pair == "&>":
            if grouped and c == "<":
                raise ParseError("unsupported redirected group input")
            if pair == "<<":
                raise ParseError("here documents and here strings are unsupported")
            if c in "<>" and cur and "".join(cur).isdecimal() and not redirect:
                cur, has = [], False  # file descriptor prefix
            end_word()
            if redirect:
                raise ParseError("missing redirection target")
            if cmd.startswith("&>>", i):
                redirect = "&>>"
            else:
                redirect = pair if pair in (">>", ">|", ">&", "<&", "<>", "&>") else c
            i += len(redirect) - 1
        elif pair in ("&&", "||", "|&"):
            end_seg("|" if pair == "|&" else pair)
            i += 1
        elif c in "\n;&|":
            end_seg(c)
        elif c == "(" or (c == "{" and not has and not seg.words and cmd[i + 1 : i + 2].isspace()):
            if has or seg.words or redirect or grouped:
                raise ParseError("unsupported group position")
            j = _match_group(cmd, i)
            nested(cmd[i + 1 : j], piped=seg.piped)
            grouped = True
            i = j
        elif c == ")":
            raise ParseError("unexpected closing parenthesis")
        else:
            cur.append(c)
            has = True
        i += 1

    if quote:
        raise ParseError("unterminated quote")
    end_seg("")
    if len(segs) > MAX_SEGMENTS:
        raise ParseError("too many segments")
    return segs
