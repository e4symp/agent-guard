"""Conservative shell tokenizer. Never execute or expand a command.

Operators are recognized before quote removal, so redirections, substitutions
and literal text stay distinct. Unsupported syntax raises ParseError.
"""
from __future__ import annotations

import re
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


def parse(cmd: str, _depth: int = 0, *, _piped: bool = False) -> list[Segment]:
    if not isinstance(cmd, str):
        raise ParseError("command must be a string")
    if len(cmd) > MAX_LEN:
        raise ParseError("command too long")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", cmd):
        raise ParseError("unsupported control character")
    return _parse(cmd, 0, _depth, _piped, "")[0]


def _parse(cmd: str, i: int, depth: int, piped: bool, closing: str) -> tuple[list[Segment], int]:
    """Consume one scope. Quotes and comments belong to the innermost scope."""
    if depth > MAX_DEPTH:
        raise ParseError("nesting too deep")
    segs: list[Segment] = []
    seg = Segment(piped=piped)
    cur: list[str] = []
    has = quoted = grouped = pending = False
    quote = redirect = None
    n = len(cmd)

    def end_word() -> None:
        nonlocal cur, has, quoted, redirect
        if has:
            word = "".join(cur)
            if redirect:
                if not word:
                    raise ParseError("empty redirection target")
                if redirect == "<&":
                    seg.process_input = True
                if redirect not in ("<&", ">&") or not (re.fullmatch(r"[0-9]+", word) or word == "-"):
                    seg.redirects.append((redirect, word))
                redirect = None
            elif grouped:
                raise ParseError("unexpected word after group")
            else:
                seg.words.append(word)
        cur, has, quoted = [], False, False

    def end_seg(op: str) -> None:
        nonlocal seg, grouped, pending
        end_word()
        if redirect:
            raise ParseError("missing redirection target")
        if seg.words or seg.redirects:
            segs.append(seg)
            if len(segs) > MAX_SEGMENTS:
                raise ParseError("too many segments")
        elif not grouped:
            if op == "\n":
                return  # A line break after a pipe does not break the pipe.
            if op or pending:
                raise ParseError("missing command")
        seg = Segment(piped=piped or op == "|")
        grouped = False
        pending = op in ("|", "&&", "||")

    def nested(parts: list[Segment]) -> None:
        if not parts:
            raise ParseError("empty substitution or group")
        segs.extend(parts)
        if len(segs) > MAX_SEGMENTS:
            raise ParseError("too many segments")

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
                has = quoted = True
            i += 2
            continue
        if c == "`":
            j = i + 1
            while j < n and cmd[j] != "`":
                j += 1 if cmd[j] != "\\" else 2
            if j >= n:
                raise ParseError("unterminated backtick")
            nested(parse(cmd[i + 1 : j].replace("\\`", "`"), depth + 1, _piped=seg.piped))
            cur.append("$(...)")
            has = True
            i = j + 1
            continue
        if pair == "$(" or (not quote and pair in ("<(", ">(")):
            parts, j = _parse(cmd, i + 2, depth + 1, seg.piped or c == ">", ")")
            nested(parts)
            if c == "<":
                seg.process_input = True
            cur.append(c + "(...)")
            has = True
            i = j + 1
            continue
        if pair == "${":
            j = cmd.find("}", i)
            if j < 0 or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", cmd[i + 2 : j]):
                raise ParseError("unsupported parameter expansion")
            cur.append(cmd[i : j + 1])
            has = True
            i = j + 1
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
            has = quoted = True
        elif quote == '"':
            cur.append(c)
        elif c == "'":
            quote = "'"
            has = quoted = True
        elif pair in ("$'", '$"'):
            raise ParseError("unsupported dollar quoting")
        elif c == "#" and not has:
            j = cmd.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c in " \t":
            end_word()
        elif c == closing and (c == ")" or not has):
            if c == "}" and (seg.words or seg.redirects or grouped):
                raise ParseError("missing separator before closing brace")
            break
        elif c.isspace() and c != "\n":
            raise ParseError("ambiguous whitespace")
        elif c in "<>" or pair == "&>":
            if grouped and c == "<":
                raise ParseError("unsupported redirected group input")
            if pair == "<<":
                raise ParseError("here documents and here strings are unsupported")
            if c in "<>" and cur and not quoted and not redirect and re.fullmatch(r"[0-9]+", "".join(cur)):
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
            parts, j = _parse(cmd, i + 1, depth + 1, seg.piped, ")" if c == "(" else "}")
            nested(parts)
            grouped = True
            i = j
        elif c == ")" or (c == "}" and not has and not seg.words):
            raise ParseError("unexpected closing delimiter")
        else:
            cur.append(c)
            has = True
        i += 1

    if quote:
        raise ParseError("unterminated quote")
    if closing and i == n:
        raise ParseError("unbalanced group")
    end_seg("")
    return segs, i
