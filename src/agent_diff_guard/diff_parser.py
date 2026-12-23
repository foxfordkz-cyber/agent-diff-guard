"""Unified diff -> list of FileDiff with post-image line numbers of every added line.

Accepts ``git diff`` output (with or without ``diff --git`` headers, ``index`` lines, ``a/``/``b/``
prefixes, or the prefixes ``diff.noprefix`` and ``diff.mnemonicPrefix`` produce) and plain
``diff -u`` output. CRLF input and Windows ``\\`` separators are normalised to POSIX here, at the
entry point, so every later stage sees ``dir/file.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

Status = Literal["added", "modified", "deleted", "renamed"]

HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# What git counts as a line end, once a CRLF is normalised. Not str.splitlines(), which also breaks
# at form feeds and U+2028 and would shift every line number after one.
_LINE_END = re.compile(r"\r?\n")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


class DiffParseError(ValueError):
    def __init__(self, line_no: int, message: str) -> None:
        super().__init__(f"diff line {line_no}: {message}")
        self.line_no = line_no


@dataclass(frozen=True, slots=True)
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    added: tuple[int, ...]  # post-image line numbers of '+' lines
    old_lines: tuple[str, ...]  # pre-image text of the hunk: its context and '-' lines, in order


@dataclass(frozen=True, slots=True)
class FileDiff:
    path: str  # new path; the old path for deleted files
    old_path: str | None
    status: Status
    hunks: tuple[Hunk, ...]
    is_binary: bool = False

    @property
    def added_lines(self) -> frozenset[int]:
        return frozenset(n for h in self.hunks for n in h.added)

    def pre_image(self, post: str) -> str | None:
        """The base version, rebuilt from the post-image and the hunks. None for an added file."""
        if self.status == "added":
            return None
        lines = _LINE_END.split(post)
        if lines[-1] == "":  # a final newline ends a line, it does not start one
            lines.pop()
        out: list[str] = []
        pos = 0
        for h in self.hunks:
            first = h.new_start - 1 if h.new_len else h.new_start  # `+2,0` means "after line 2"
            out += lines[pos:first]
            out += h.old_lines
            pos = first + h.new_len
        out += lines[pos:]
        return "\n".join(out) + "\n"


def _unquote(raw: str) -> str:
    """Undo git's C-style quoting: "caf\\303\\251.py" -> café.py."""
    if not (len(raw) >= 2 and raw[0] == raw[-1] == '"'):
        return raw
    body, out, i = raw[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out += ch.encode()
            i += 1
        elif body[i + 1 : i + 4].isdigit() and len(body[i + 1 : i + 4]) == 3:
            out.append(int(body[i + 1 : i + 4], 8))
            i += 4
        else:
            out.append(_ESCAPES.get(body[i + 1 : i + 2], ord(body[i + 1 : i + 2] or "\\")))
            i += 2
    return out.decode("utf-8", errors="replace")


def _clean_path(raw: str, prefix: str) -> str | None:
    raw = raw.split("\t", 1)[0]  # `diff -u` appends a tab and a timestamp
    if raw == "/dev/null":
        return None
    path = _unquote(raw).replace("\\", "/")
    path = path.removeprefix(prefix)
    return path.removeprefix("./")


def _header_prefixes(rest: str) -> tuple[str, str] | None:
    """The path prefixes in a `diff --git` line: 'a/x b/x' -> ('a/', 'b/'), 'c/x w/x' -> ('c/', 'w/')
    (diff.mnemonicPrefix), 'b/x b/x' -> ('', '') (diff.noprefix, so b/ is a real directory).
    None when the two paths differ: a rename, whose `rename from/to` lines carry no prefix."""
    half = len(rest) // 2
    if rest[half : half + 1] != " ":
        return None
    old, new = _unquote(rest[:half]), _unquote(rest[half + 1 :])
    if old == new:
        return "", ""
    if old[1:2] == new[1:2] == "/" and old[2:] == new[2:]:
        return old[:2], new[:2]
    return None


def _split_git_header(rest: str, prefixes: tuple[str, str] | None) -> tuple[str | None, str | None]:
    """'a/x b/x' -> ('x', 'x'). Only used when ---/+++ lines are absent (binary, mode-only)."""
    if prefixes is not None:  # unambiguous when old and new path are equal
        half = len(rest) // 2
        return _clean_path(rest[:half], prefixes[0]), _clean_path(rest[half + 1 :], prefixes[1])
    if rest.startswith('"'):
        end = rest.index('"', 1)
        return _clean_path(rest[: end + 1], "a/"), _clean_path(rest[end + 2 :], "b/")
    old, _, new = rest.partition(" b/")
    return _clean_path(old, "a/"), _clean_path("b/" + new, "b/")


@dataclass
class _Builder:
    old_path: str | None = None
    new_path: str | None = None
    status: Status = "modified"
    binary: bool = False
    prefixes: tuple[str, str] = ("a/", "b/")
    paths_known: bool = False  # `rename from/to` and `copy from/to` name the paths without a prefix
    hunks: list[Hunk] = field(default_factory=list)

    def build(self) -> FileDiff | None:
        path = self.new_path or self.old_path
        if path is None:
            return None
        status = self.status
        if status == "modified" and self.old_path is None:
            status = "added"
        elif status == "modified" and self.new_path is None:
            status = "deleted"
        return FileDiff(path, self.old_path, status, tuple(self.hunks), self.binary)


def parse_unified_diff(text: str) -> list[FileDiff]:
    lines = [line.removesuffix("\r") for line in text.removesuffix("\n").split("\n")]
    files: list[FileDiff] = []
    cur: _Builder | None = None

    def flush() -> None:
        if cur is not None and (fd := cur.build()) is not None:
            files.append(fd)

    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            flush()
            cur = _Builder()
            header = line[len("diff --git ") :]
            prefixes = _header_prefixes(header)
            cur.old_path, cur.new_path = _split_git_header(header, prefixes)
            cur.prefixes = prefixes or cur.prefixes
        elif line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            if cur is None or cur.hunks:  # plain `diff -u`: no git header starts the file
                flush()
                cur = _Builder()
            if not cur.paths_known:
                cur.old_path = _clean_path(line[4:], cur.prefixes[0])
                cur.new_path = _clean_path(lines[i + 1][4:], cur.prefixes[1])
            i += 1
        elif cur is None:
            pass  # preamble (commit message, `git format-patch` headers)
        elif line.startswith("new file mode"):
            cur.status, cur.old_path = "added", None
        elif line.startswith("deleted file mode"):
            cur.status, cur.new_path = "deleted", None
        elif line.startswith(("rename from ", "copy from ")):
            cur.old_path = _clean_path(line.split(" ", 2)[2], "")
            cur.status = "renamed" if line.startswith("rename") else "added"
        elif line.startswith(("rename to ", "copy to ")):
            cur.new_path = _clean_path(line.split(" ", 2)[2], "")
            cur.paths_known = True
        elif line.startswith(("Binary files ", "GIT binary patch")):
            cur.binary = True
        elif m := HUNK_HEADER.match(line):
            i = _read_hunk(lines, i, m, cur)
            continue
        i += 1
    flush()
    return files


def _read_hunk(lines: list[str], i: int, m: re.Match[str], cur: _Builder) -> int:
    old_start, new_start = int(m.group(1)), int(m.group(3))
    old_len = int(m.group(2)) if m.group(2) is not None else 1
    new_len = int(m.group(4)) if m.group(4) is not None else 1
    old_left, new_left, new_no = old_len, new_len, new_start
    added: list[int] = []
    old_lines: list[str] = []
    i += 1
    while old_left > 0 or new_left > 0:
        if i >= len(lines):
            raise DiffParseError(i, f"hunk ends early: {old_left} old / {new_left} new lines missing")
        body = lines[i]
        tag = body[:1]
        if tag in (" ", ""):  # some tools strip the space of an empty context line
            old_lines.append(body[1:])
            old_left, new_left, new_no = old_left - 1, new_left - 1, new_no + 1
        elif tag == "-":
            old_lines.append(body[1:])
            old_left -= 1
        elif tag == "+":
            added.append(new_no)
            new_left, new_no = new_left - 1, new_no + 1
        elif tag != "\\":  # "\ No newline at end of file" carries no line
            raise DiffParseError(i + 1, f"unexpected line inside hunk: {body[:40]!r}")
        if old_left < 0 or new_left < 0:
            raise DiffParseError(i + 1, "hunk has more lines than its header declares")
        i += 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    if i < len(lines) and lines[i][:1] in ("+", "-"):
        next_file = lines[i].startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")
        if not next_file:
            raise DiffParseError(i + 1, "hunk has more lines than its header declares")
    cur.hunks.append(Hunk(old_start, old_len, new_start, new_len, tuple(added), tuple(old_lines)))
    return i
