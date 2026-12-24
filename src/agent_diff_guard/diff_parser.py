"""Unified diff -> list of FileDiff with post-image line numbers of every added line.

Accepts ``git diff`` output (with or without ``diff --git`` headers, ``index`` lines, ``a/``/``b/``
or ``diff.mnemonicPrefix`` prefixes) and plain ``diff -u`` output. CRLF input and Windows ``\\``
separators are normalised to POSIX here, at the entry point, so every later stage sees
``dir/file.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

Status = Literal["added", "modified", "deleted", "renamed"]

HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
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
    added_text: tuple[str, ...]  # and their text
    old_lines: tuple[str, ...]  # pre-image text of the hunk: its context and '-' lines, in order
    new_lines: tuple[str, ...]  # post-image text of the hunk: its context and '+' lines, in order
    removed: tuple[int, ...]  # post-image line numbers that '-' lines stood directly above


@dataclass(frozen=True, slots=True)
class FileDiff:
    path: str  # new path; the old path for deleted files
    old_path: str | None
    status: Status
    hunks: tuple[Hunk, ...]
    is_binary: bool = False
    is_symlink: bool = False  # its one line of text is the path it points at

    @property
    def added_lines(self) -> frozenset[int]:
        return frozenset(n for h in self.hunks for n in h.added)

    @property
    def removed_above(self) -> frozenset[int]:
        return frozenset(n for h in self.hunks for n in h.removed)

    def matches(self, post: str) -> bool:
        """Whether `post` has the added lines where the diff has them. If not, their numbers mean nothing:
        `post` is another version, or git decodes the file differently (`working-tree-encoding`)."""
        lines = [line.rstrip("\r") for line in post.split("\n")]
        if not self.added_lines:  # nothing but deletions: the lines around them have to be there
            return all(
                [line.rstrip("\r") for line in h.new_lines] == lines[h.new_start - 1 :][: h.new_len]
                for h in self.hunks
                if h.new_len
            )
        added = (pair for h in self.hunks for pair in zip(h.added, h.added_text, strict=True))
        return all(n <= len(lines) and lines[n - 1] == text.rstrip("\r") for n, text in added)

    def pre_image(self, post: str) -> str | None:
        """The base version, rebuilt from the post-image and the hunks. None for an added file."""
        if self.status == "added":
            return None
        lines = [line.removesuffix("\r") for line in post.removesuffix("\n").split("\n")]  # git's lines, not str's
        out: list[str] = []
        pos = 0
        for h in self.hunks:
            first = h.new_start - 1 if h.new_len else h.new_start  # `+2,0` means "after line 2"
            out += lines[pos:first]
            out += h.old_lines
            pos = first + h.new_len
        out += lines[pos:]
        return "\n".join(out).removeprefix("\ufeff") + "\n"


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


# `diff.mnemonicPrefix`: (i)ndex, (w)ork tree, (c)ommit, (o)bject instead of a/ and b/
_PREFIXES = [("a", "b"), *((o, n) for o in "iwco" for n in "iwco" if o != n)]


def _prefixes(header: str) -> tuple[str, str]:
    """The path prefixes a `diff --git` header uses; ("", "") for `diff.noprefix`."""
    for old, new in _PREFIXES:
        if header.startswith((f"{old}/", f'"{old}/')) and (f" {new}/" in header or f' "{new}/' in header):
            return f"{old}/", f"{new}/"
    return "", ""


def _clean_path(raw: str, prefix: str) -> str | None:
    raw = raw.split("\t", 1)[0]  # `diff -u` appends a tab and a timestamp
    if raw == "/dev/null":
        return None
    path = _unquote(raw).replace("\\", "/")
    path = path.removeprefix(prefix)
    return path.removeprefix("./")


def _split_git_header(rest: str, old_prefix: str, new_prefix: str) -> tuple[str | None, str | None]:
    """'a/x b/x' -> ('x', 'x'). Only used when ---/+++ lines are absent (binary, mode-only)."""
    if rest.startswith('"'):
        end = rest.index('"', 1)
        return _clean_path(rest[: end + 1], old_prefix), _clean_path(rest[end + 2 :], new_prefix)
    half = len(rest) // 2
    if rest[half : half + 1] == " ":  # unambiguous when old and new path are equal
        return _clean_path(rest[:half], old_prefix), _clean_path(rest[half + 1 :], new_prefix)
    old, _, new = rest.partition(f" {new_prefix}")
    return _clean_path(old, old_prefix), _clean_path(new, "")


@dataclass
class _Builder:
    old_path: str | None = None
    new_path: str | None = None
    status: Status = "modified"
    binary: bool = False
    symlink: bool = False
    prefixes: tuple[str, str] = ("a/", "b/")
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
        return FileDiff(path, self.old_path, status, tuple(self.hunks), self.binary, self.symlink)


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
            header = line[len("diff --git ") :]
            cur = _Builder(prefixes=_prefixes(header))
            cur.old_path, cur.new_path = _split_git_header(header, *cur.prefixes)
        elif line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            if cur is None or cur.hunks:  # plain `diff -u`: no git header starts the file
                flush()
                cur = _Builder()
            cur.old_path = _clean_path(line[4:], cur.prefixes[0])
            cur.new_path = _clean_path(lines[i + 1][4:], cur.prefixes[1])
            i += 1
        elif cur is None:
            pass  # preamble (commit message, `git format-patch` headers)
        elif line.startswith("new file mode"):
            cur.status, cur.old_path = "added", None
            cur.symlink = line.endswith(" 120000")
        elif line.startswith("index ") and line.endswith(" 120000"):
            cur.symlink = True
        elif line.startswith("deleted file mode"):
            cur.status, cur.new_path = "deleted", None
        elif line.startswith(("rename from ", "copy from ")):
            cur.old_path = _clean_path(line.split(" ", 2)[2], "")
            cur.status = "renamed" if line.startswith("rename") else "added"
        elif line.startswith(("rename to ", "copy to ")):
            cur.new_path = _clean_path(line.split(" ", 2)[2], "")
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
    old_left, new_left = old_len, new_len
    new_no = new_start if new_len else new_start + 1  # `+2,0` means "after line 2"
    added: list[int] = []
    added_text: list[str] = []
    old_lines: list[str] = []
    new_lines: list[str] = []
    removed: list[int] = []
    i += 1
    while old_left > 0 or new_left > 0:
        if i >= len(lines):
            raise DiffParseError(i, f"hunk ends early: {old_left} old / {new_left} new lines missing")
        body = lines[i]
        tag = body[:1]
        if tag in (" ", ""):  # some tools strip the space of an empty context line
            old_lines.append(body[1:])
            new_lines.append(body[1:])
            old_left, new_left, new_no = old_left - 1, new_left - 1, new_no + 1
        elif tag == "-":
            old_lines.append(body[1:])
            if new_no not in removed[-1:]:
                removed.append(new_no)
            old_left -= 1
        elif tag == "+":
            added.append(new_no)
            added_text.append(body[1:])
            new_lines.append(body[1:])
            new_left, new_no = new_left - 1, new_no + 1
        elif tag != "\\":  # "\ No newline at end of file" carries no line
            raise DiffParseError(i + 1, "unexpected line inside hunk")  # not its text: it can hold a secret
        if old_left < 0 or new_left < 0:
            raise DiffParseError(i + 1, "hunk has more lines than its header declares")
        i += 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    if i < len(lines) and lines[i][:1] in ("+", "-"):
        next_file = lines[i].startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ ")
        if not next_file:
            raise DiffParseError(i + 1, "hunk has more lines than its header declares")
    texts = tuple(added_text), tuple(old_lines), tuple(new_lines)
    cur.hunks.append(Hunk(old_start, old_len, new_start, new_len, tuple(added), *texts, tuple(removed)))
    return i
