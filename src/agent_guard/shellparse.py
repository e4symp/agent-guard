"""Minimal shell tokenizer: splits a command line into simple-command segments.

It understands quotes, escapes, `;` `&&` `||` `|` `&` newlines, subshells,
`$(...)` and backtick substitutions (parsed recursively). It is intentionally
conservative: anything it cannot parse raises ParseError, which callers treat
as deny.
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
    piped: bool = False  # stdin comes from the previous segment via a pipe


def _match_paren(s: str, i: int) -> int:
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
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ParseError("unbalanced parenthesis")


def parse(cmd: str, _depth: int = 0) -> list[Segment]:
    if not isinstance(cmd, str):
        raise ParseError("command must be a string")
    if len(cmd) > MAX_LEN:
        raise ParseError("command too long")
    if _depth > MAX_DEPTH:
        raise ParseError("nesting too deep")
    if "\x00" in cmd:
        raise ParseError("NUL byte in command")

    segs: list[Segment] = []
    words: list[str] = []
    cur: list[str] = []
    has = False
    quote = None
    piped_next = False
    n = len(cmd)
    i = 0

    def end_word() -> None:
        nonlocal cur, has
        if has:
            words.append("".join(cur))
        cur, has = [], False

    def end_seg(pipe_after: bool) -> None:
        nonlocal words, piped_next
        end_word()
        if words:
            segs.append(Segment(words, piped_next))
        words = []
        piped_next = pipe_after

    while i < n:
        c = cmd[i]
        if quote == "'":
            if c == "'":
                quote = None
            else:
                cur.append(c)
            i += 1
            continue
        if c == "\\":
            if i + 1 < n:
                nxt = cmd[i + 1]
                if nxt == "\n":
                    pass
                elif quote == '"' and nxt not in '"\\$`':
                    cur.append(c + nxt)
                    has = True
                else:
                    cur.append(nxt)
                    has = True
            i += 2
            continue
        if c == "`":
            j = i + 1
            while j < n and cmd[j] != "`":
                j += 1 if cmd[j] != "\\" else 2
            if j >= n:
                raise ParseError("unterminated backtick")
            segs.extend(parse(cmd[i + 1 : j].replace("\\`", "`"), _depth + 1))
            cur.append("$(...)")
            has = True
            i = j + 1
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "(":
            j = _match_paren(cmd, i + 1)
            segs.extend(parse(cmd[i + 2 : j], _depth + 1))
            cur.append("$(...)")
            has = True
            i = j + 1
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "{":
            j = cmd.find("}", i)
            if j < 0:
                raise ParseError("unterminated ${")
            cur.append(cmd[i : j + 1])
            has = True
            i = j + 1
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
            has = True
            i += 1
            continue
        if quote == '"':
            cur.append(c)
            i += 1
            continue
        if c == "'":
            quote = "'"
            has = True
            i += 1
            continue
        if c in " \t\r":
            end_word()
        elif c == "\n" or c == ";":
            end_seg(False)
        elif c == "&":
            prev = cmd[i - 1] if i else ""
            nxt = cmd[i + 1] if i + 1 < n else ""
            if prev in "<>" and prev or nxt == ">":
                cur.append(c)  # redirect like >&2 or &>file
                has = True
            else:
                if nxt == "&":
                    i += 1
                end_seg(False)
        elif c == "|":
            if i + 1 < n and cmd[i + 1] == "|":
                i += 1
                end_seg(False)
            else:
                if i + 1 < n and cmd[i + 1] == "&":
                    i += 1
                end_seg(True)
        elif c in "()":
            end_seg(False)
        else:
            cur.append(c)
            has = True
        i += 1

    if quote:
        raise ParseError("unterminated quote")
    end_seg(False)
    if len(segs) > MAX_SEGMENTS:
        raise ParseError("too many segments")
    return segs
