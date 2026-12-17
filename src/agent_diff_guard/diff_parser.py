"""Parse unified diffs (``git diff`` output and plain ``diff -u``) into :class:`FileDiff`."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from agent_diff_guard.models import FileDiff, FileStatus, Hunk

__all__ = ["DiffParseError", "parse_unified_diff"]

_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_OCTAL = re.compile(rb"\\([0-7]{3})")
_SIMPLE_ESCAPES = {b"\\\\": b"\\", b'\\"': b'"', b"\\t": b"\t", b"\\n": b"\n", b"\\r": b"\r"}


class DiffParseError(ValueError):
    """Raised when the diff is malformed; ``line`` is the 1-based line in the diff text."""

    def __init__(self, message: str, line: int) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line


@dataclass
class _Builder:
    old_path: str | None = None
    new_path: str | None = None
    status: FileStatus = "modified"
    is_binary: bool = False
    prefixed: bool = True
    hunks: list[Hunk] = field(default_factory=list)

    def build(self) -> FileDiff | None:
        path = self.new_path if self.status != "deleted" else self.old_path
        path = path or self.old_path
        if path is None:
            return None
        old_path = self.old_path if self.status in ("renamed", "modified") else None
        if self.status == "modified" and old_path == path:
            old_path = None
        return FileDiff(
            path=path,
            old_path=old_path,
            status=self.status,
            hunks=tuple(self.hunks),
            is_binary=self.is_binary,
        )


def parse_unified_diff(text: str) -> list[FileDiff]:
    """Parse ``text`` into one :class:`FileDiff` per file, in diff order."""
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    files: list[FileDiff] = []
    current: _Builder | None = None
    in_header = False
    i = 0

    def finish() -> None:
        if current is not None and (built := current.build()) is not None:
            files.append(built)

    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            finish()
            current = _Builder()
            in_header = True
            _apply_git_header(current, line[len("diff --git ") :])
        elif line.startswith("--- ") and _is_file_header(lines, i):
            if current is None or not in_header:
                finish()
                current = _Builder(prefixed=_looks_prefixed(line[4:], lines[i + 1][4:]))
            in_header = True
            path = _clean_path(line[4:], "a/", current.prefixed)
            if path is None:
                current.status = "added"
            else:
                current.old_path = path
        elif line.startswith("+++ ") and current is not None and in_header:
            path = _clean_path(line[4:], "b/", current.prefixed)
            if path is None:
                current.status = "deleted"
            else:
                current.new_path = path
                if current.old_path is None and current.status != "added":
                    current.old_path = path
        elif line.startswith("@@"):
            if current is None:
                raise DiffParseError("hunk outside of a file section", i + 1)
            in_header = False
            hunk, i = _parse_hunk(lines, i)
            current.hunks.append(hunk)
            continue
        elif current is not None and in_header:
            _apply_extended_header(current, line)
        i += 1
    finish()
    return files


def _looks_prefixed(old: str, new: str) -> bool:
    return old.startswith(("a/", "/dev/null")) and new.startswith(("b/", "/dev/null"))


def _is_file_header(lines: list[str], i: int) -> bool:
    return i + 1 < len(lines) and lines[i + 1].startswith("+++ ")


def _apply_extended_header(current: _Builder, line: str) -> None:
    if line.startswith("new file mode"):
        current.status = "added"
        current.old_path = None
    elif line.startswith("deleted file mode"):
        current.status = "deleted"
    elif line.startswith("rename from "):
        current.status = "renamed"
        current.old_path = _unquote(line[len("rename from ") :])
    elif line.startswith("rename to "):
        current.status = "renamed"
        current.new_path = _unquote(line[len("rename to ") :])
    elif line.startswith("Binary files ") or line == "GIT binary patch":
        current.is_binary = True


def _apply_git_header(current: _Builder, rest: str) -> None:
    """Best-effort paths from ``diff --git`` for sections without ---/+++ lines."""
    if rest.startswith('"'):
        old, tail = _split_quoted(rest)
        new = _unquote(tail.strip())
    else:
        old, new = _split_unquoted_pair(rest)
    current.prefixed = old.startswith("a/") and new.startswith("b/")
    current.old_path = old[2:] if current.prefixed else old
    current.new_path = new[2:] if current.prefixed else new


def _split_unquoted_pair(rest: str) -> tuple[str, str]:
    if rest.endswith('"'):
        start = rest.rfind(' "')
        return rest[:start], _unquote(rest[start + 1 :])
    candidates = [m.start() for m in re.finditer(" ", rest)]
    for pos in candidates:
        old, new = rest[:pos], rest[pos + 1 :]
        if old[2:] == new[2:]:
            return old, new
    for pos in candidates:
        if rest[pos + 1 :].startswith("b/"):
            return rest[:pos], rest[pos + 1 :]
    pos = candidates[0] if candidates else len(rest)
    return rest[:pos], rest[pos + 1 :]


def _split_quoted(rest: str) -> tuple[str, str]:
    """Split ``"quoted old" new`` into the unquoted old path and the remainder."""
    escaped = False
    for idx in range(1, len(rest)):
        char = rest[idx]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            return _unquote(rest[: idx + 1]), rest[idx + 1 :]
    return _unquote(rest), ""


def _clean_path(raw: str, prefix: str, prefixed: bool) -> str | None:
    value = raw.split("\t", 1)[0]
    value = _unquote(value) if value.startswith('"') else value.rstrip()
    if value == "/dev/null":
        return None
    if prefixed and value.startswith(prefix):
        return value[len(prefix) :]
    return value


def _unquote(value: str) -> str:
    """Undo git's C-style path quoting (octal escapes are UTF-8 bytes)."""
    if not (len(value) >= 2 and value.startswith('"') and value.endswith('"')):
        return value
    raw = value[1:-1].encode("utf-8")
    for escaped, plain in _SIMPLE_ESCAPES.items():
        raw = raw.replace(escaped, plain)
    raw = _OCTAL.sub(lambda m: bytes([int(m.group(1), 8)]), raw)
    return raw.decode("utf-8", errors="replace")


def _parse_hunk(lines: list[str], start: int) -> tuple[Hunk, int]:
    header = lines[start]
    match = _HUNK_HEADER.match(header)
    if match is None:
        raise DiffParseError(f"malformed hunk header {header!r}", start + 1)
    old_start, new_start = int(match.group(1)), int(match.group(3))
    old_len = int(match.group(2)) if match.group(2) is not None else 1
    new_len = int(match.group(4)) if match.group(4) is not None else 1
    old_left, new_left = old_len, new_len
    new_line = new_start
    added: list[int] = []
    i = start + 1
    while old_left > 0 or new_left > 0:
        if i >= len(lines):
            raise DiffParseError("hunk ends before its declared length", i)
        line = lines[i]
        marker = line[:1]
        if marker == "+":
            if new_left == 0:
                raise DiffParseError("more added lines than the hunk header declares", i + 1)
            added.append(new_line)
            new_line += 1
            new_left -= 1
        elif marker == "-":
            if old_left == 0:
                raise DiffParseError("more removed lines than the hunk header declares", i + 1)
            old_left -= 1
        elif marker in (" ", ""):
            if old_left == 0 or new_left == 0:
                raise DiffParseError("more context lines than the hunk header declares", i + 1)
            old_left -= 1
            new_left -= 1
            new_line += 1
        elif marker != "\\":
            raise DiffParseError(f"unexpected line inside hunk: {line!r}", i + 1)
        i += 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    hunk = Hunk(old_start, old_len, new_start, new_len, tuple(added))
    return hunk, i
