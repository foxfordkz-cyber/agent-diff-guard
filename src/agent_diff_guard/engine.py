"""Orchestration: diff -> post-images -> ast -> detectors -> diff-scope filter -> AuditReport."""

from __future__ import annotations

import ast
import codecs
import contextlib
import os
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from agent_diff_guard import __version__, recovery
from agent_diff_guard.detectors import DETECTORS, Hit, Module
from agent_diff_guard.diff_parser import FileDiff, parse_unified_diff
from agent_diff_guard.models import (
    AuditReport,
    Finding,
    ParseIssue,
    RuleId,
    Severity,
    SourceSpan,
    Suppression,
    ToolInfo,
    expected_gate,
)
from agent_diff_guard.project import Projects, is_test_code
from agent_diff_guard.rules import RULES
from agent_diff_guard.suppression import Ignore, ignores


class FileSource(Protocol):
    def read(self, path: str) -> str | None:
        """Post-image text of `path`, or None if it does not exist."""

    def entries(self, directory: str) -> tuple[frozenset[str], frozenset[str]]:
        """(file names, names of subdirectories that hold Python files) in `directory` ('' = root)."""


PACKAGE_DEPTH = 5  # a namespace package may hold its first .py file a few levels down
SKIPPED_DIRS = {"node_modules", "__pycache__", "venv", "site-packages"}


class MemorySource:
    def __init__(self, files: Mapping[str, str]) -> None:
        self.files = files

    def read(self, path: str) -> str | None:
        return self.files.get(path)

    def entries(self, directory: str) -> tuple[frozenset[str], frozenset[str]]:
        names, packages = set(), set()
        prefix = f"{directory}/" if directory else ""
        for path in self.files:
            if path.startswith(prefix):
                head, *rest = path[len(prefix) :].split("/")
                if not rest:
                    names.add(head)
                elif path.endswith(".py") and len(rest) <= PACKAGE_DEPTH:
                    packages.add(head)
        return frozenset(names), frozenset(packages)


class DirSource:
    """Reads the post-image from a work tree (`adg scan --base` diffs against the work tree)."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def read(self, path: str) -> str | None:
        target = self.root / path
        if not target.is_file():
            return None
        raw = target.read_bytes()
        if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):  # `pip freeze > requirements.txt` in PowerShell
            return raw.decode("utf-16", errors="replace")
        return raw.decode("utf-8", errors="replace")

    def entries(self, directory: str) -> tuple[frozenset[str], frozenset[str]]:
        base = self.root / directory
        names, packages = set(), set()
        for entry in _scandir(base):
            if entry.is_file():
                if not entry.is_symlink() or self._contains(entry.path):
                    names.add(entry.name)
            elif self._holds_python(entry, PACKAGE_DEPTH):
                packages.add(entry.name)
        return frozenset(names), frozenset(packages)

    def _contains(self, path: str) -> bool:
        """Whether `path` may be read or listed. The MCP server narrows it to the repository."""
        return True

    def _holds_python(self, entry: os.DirEntry[str], depth: int) -> bool:
        if depth == 0 or entry.name.startswith(".") or entry.name in SKIPPED_DIRS or not entry.is_dir():
            return False
        children = _scandir(entry) if self._contains(entry.path) else []
        return any(c.name.endswith(".py") for c in children) or any(self._holds_python(c, depth - 1) for c in children)


def _scandir(directory: Path | os.DirEntry[str]) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(directory) as it:
            return list(it)
    except OSError:  # missing, unreadable or not a directory
        return []


RECOVERED_PENALTY = 0.15
MAX_MESSAGE = 1000  # Finding.message
NEWLINE = re.compile(r"\r\n|\r|\n")  # what ast counts as a line; str.splitlines() also splits on \f, \x85, ...
LONE_CR = re.compile(r"\r(?!\n)")
PYTHON_PATH = re.compile(r"[\w./-]+\.py")
# A made-up package or a leaked key is as bad in a test as anywhere else.
SAME_IN_TESTS = {RuleId.UNRESOLVABLE_IMPORT, RuleId.HARDCODED_SECRET}


def _severity(hit: Hit, path: str) -> Severity:
    """Test code is one level milder (ARCHITECTURE_SPEC.md section 3)."""
    if hit.rule_id in SAME_IN_TESTS or not is_test_code(path):
        return hit.severity
    levels = list(Severity)  # critical first
    return levels[min(levels.index(hit.severity) + 1, len(levels) - 1)]


def _ranges(lines: frozenset[int]) -> str:
    """{3, 4, 5, 9} -> 'lines 3-5, 9'."""
    out: list[str] = []
    for n in sorted(lines):
        if out and out[-1].split("-")[-1] == str(n - 1):
            out[-1] = f"{out[-1].split('-')[0]}-{n}"
        else:
            out.append(str(n))
    return ("line " if len(lines) == 1 else "lines ") + ", ".join(out)


def visible(text: str) -> str:
    """`text` with every character that does not print written as an escape: a newline, a terminal
    control sequence or a direction override in scanned text must not change how the output reads."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _ast_lines(text: str, git_lines: frozenset[int]) -> frozenset[int]:
    """git ends a line at `\\n`, `ast` also at a lone `\\r`: one added line can be several for the rules."""
    if not LONE_CR.search(text):  # nearly every file
        return git_lines
    out: set[int] = set()
    first = 1
    for number, line in enumerate(text.split("\n"), start=1):
        count = len(NEWLINE.split(line.removesuffix("\r")))
        if number in git_lines:
            out.update(range(first, first + count))
        first += count
    return frozenset(out)


def _column(line: str, byte_offset: int) -> int:
    """ast columns are UTF-8 byte offsets; SARIF and our model use 1-based code points."""
    return len(line.encode()[:byte_offset].decode(errors="ignore")) + 1


def blank_literals(literals: Iterable[ast.Constant], lines: list[str]) -> list[str]:
    """`lines` with every one of these str or bytes literals replaced, on however many lines and in however
    many pieces it is written. Works on source positions, because the text of a literal with escapes
    (`"-----BEGIN KEY-----\\nMII..."`) differs from its value. The tree is blanked too, so messages
    that quote code cannot show the value either."""
    out = list(lines)
    outer: list[ast.Constant] = []
    end = (0, 0)
    for lit in sorted(literals, key=lambda n: (n.lineno, n.col_offset, -(n.end_lineno or 0), -(n.end_col_offset or 0))):
        if (lit.lineno, lit.col_offset) < end:  # before Python 3.12 each part of an f-string has the span of all of it
            lit.value = "<REDACTED>"
        else:
            outer.append(lit)
            end = (lit.end_lineno or lit.lineno, lit.end_col_offset or 0)
    for lit in reversed(outer):  # keeps earlier offsets valid
        label = f"<REDACTED len={len(lit.value) if isinstance(lit.value, str | bytes) else 0}>"
        first, last = lit.lineno - 1, (lit.end_lineno or lit.lineno) - 1
        head = out[first].encode()[: lit.col_offset].decode(errors="ignore")
        tail = out[last].encode()[lit.end_col_offset or 0 :].decode(errors="ignore")
        out[first : last + 1] = [f'{head}"{label}"', *[""] * (last - first)]
        out[last] += tail
        lit.value = label
    return out


def _to_finding(hit: Hit, path: str, lines: list[str], shown: list[str]) -> tuple[Finding, str]:
    """`lines` is the source, for columns; `shown` is the source without secrets, for everything printed."""
    node = hit.node
    start = node.lineno
    end = node.end_lineno or start
    end_col = node.end_col_offset
    meta = RULES[hit.rule_id]
    finding = Finding(
        rule_id=hit.rule_id,
        rule_name=meta.name,
        severity=_severity(hit, path),
        confidence=hit.confidence,
        message=hit.message[:MAX_MESSAGE],
        location=SourceSpan(
            path=path,
            start_line=start,
            end_line=end,
            start_column=_column(lines[start - 1], node.col_offset),
            end_column=_column(lines[end - 1], end_col) if end_col is not None else None,
            snippet=shown[start - 1].strip()[:200] or None,
        ),
        fingerprint="0" * 32,  # set once findings are ordered
    )
    return finding, shown[start - 1]


@dataclass
class _FileResult:
    checked: bool = False
    issues: list[ParseIssue] = field(default_factory=list)
    hits: dict[tuple[str, int], tuple[Finding, str]] = field(default_factory=dict)  # (rule, line) -> worst finding
    ignores: dict[int, Ignore] = field(default_factory=dict)


def _check_file(fd: FileDiff, text: str, projects: Projects) -> _FileResult:
    out = _FileResult()
    text = text.removeprefix("\ufeff")  # Python runs a file that starts with a byte order mark; ast rejects it
    try:
        tree, recovered = recovery.parse(text, filename=fd.path)
    except SyntaxError as exc:
        out.issues.append(ParseIssue(path=fd.path, line=exc.lineno or None, message=f"syntax error: {exc.msg}"))
        return out
    replaced: frozenset[int] = frozenset()
    if recovered is not None:
        replaced = recovered.replaced
        out.issues.append(
            ParseIssue(
                path=fd.path,
                line=recovered.error_line or None,
                message=f"syntax error: {recovered.error_msg}; {len(replaced)} line(s) skipped "
                f"({_ranges(replaced)}), the rest of the file was checked",
            )
        )
    base = None
    if (pre := fd.pre_image(text)) is not None:
        with contextlib.suppress(SyntaxError, ValueError, RecursionError, MemoryError):
            base = ast.parse(pre)
    module = Module.build(fd.path, tree, projects.for_file(fd.path), base)
    out.ignores = ignores(text)
    lines = shown = NEWLINE.split(text)
    added = _ast_lines(text, fd.added_lines)
    for detector in DETECTORS:
        hits = list(detector(module))
        # wherever it is in the file: another rule's finding can quote the same line
        shown = blank_literals([h.secret for h in hits if h.secret is not None], shown)
        for hit in hits:
            start = hit.node.lineno
            end = hit.node.end_lineno or start
            if not any(n in added for n in range(start, end + 1)):
                continue  # the diff did not touch this code
            if replaced and any(n in replaced for n in range(start, end + 1)):
                continue  # the node holds replaced lines, so it may not mean what the author wrote
            finding, text_line = _to_finding(hit, fd.path, lines, shown)
            if replaced:  # ARCHITECTURE_SPEC.md section 2: -0.15 on a recovered parse
                conf = max(0.0, round(finding.confidence - RECOVERED_PENALTY, 2))
                finding = finding.model_copy(update={"confidence": conf})
            key = (finding.rule_id.value, start)
            if key not in out.hits or out.hits[key][0].severity.rank < finding.severity.rank:
                out.hits[key] = (finding, text_line)
    out.checked = True
    return out


def scan(diff_text: str, source: FileSource, *, fail_on: Severity = Severity.HIGH) -> AuditReport:
    projects = Projects(source)
    ignored: dict[str, dict[int, Ignore]] = {}
    found: list[tuple[Finding, str]] = []
    issues: list[ParseIssue] = []
    scanned: list[str] = []
    for fd in parse_unified_diff(diff_text):
        if fd.status == "deleted" or not fd.path.endswith(".py"):
            continue
        if fd.is_binary:
            issues.append(ParseIssue(path=fd.path, message="the diff shows it as binary: use `git diff --text`"))
            continue
        if not fd.added_lines:
            continue
        if fd.is_symlink:
            # Another Python file is checked under its own name. Only a plain path counts, because git can
            # check a link out as a file that holds its text (core.symlinks=false).
            if not all(PYTHON_PATH.fullmatch(line) for h in fd.hunks for line in h.added_text):
                issues.append(ParseIssue(path=fd.path, message="a symbolic link to a file that is not checked"))
            continue
        text = source.read(fd.path)
        if text is None:
            issues.append(ParseIssue(path=fd.path, message="post-image not found"))
            continue
        if not fd.matches(text):
            message = "the file is not the version in the diff, or an attribute makes git read it in another encoding"
            issues.append(ParseIssue(path=fd.path, message=message))
            continue
        try:
            result = _check_file(fd, text, projects)
        except (RecursionError, MemoryError):  # both are how CPython refuses a very deeply nested expression
            issues.append(ParseIssue(path=fd.path, message="an expression in it is nested too deeply to analyse"))
            continue
        issues += result.issues
        found += result.hits.values()
        ignored[fd.path] = result.ignores
        if result.checked:
            scanned.append(fd.path)

    issues += [ParseIssue(path=path, message=message[:MAX_MESSAGE]) for path, message in projects.problems]
    ordered = sorted(found, key=lambda ft: (ft[0].location.path, ft[0].location.start_line, ft[0].rule_id))
    seen: Counter[tuple[str, str, str]] = Counter()
    findings: list[Finding] = []
    suppressed: list[Suppression] = []
    for finding, text_line in ordered:
        k = (finding.rule_id.value, finding.location.path, " ".join(text_line.split()))
        fp = Finding.make_fingerprint(*k, seen[k])
        seen[k] += 1
        finding = finding.model_copy(update={"fingerprint": fp})
        ignore = ignored[finding.location.path].get(finding.location.start_line)
        if ignore is None or finding.rule_id.value not in ignore.rules:
            findings.append(finding)
        elif ignore.reason:
            suppressed.append(Suppression(finding=finding, reason=ignore.reason[:500]))
        else:
            note = ' The `adg: ignore` comment here gives no `reason="..."`, so it is not applied.'
            message = finding.message[: MAX_MESSAGE - len(note)] + note
            findings.append(finding.model_copy(update={"message": message}))
    findings.sort(key=lambda f: (-f.severity.rank, f.location.path, f.location.start_line, f.rule_id))
    return AuditReport(
        tool=ToolInfo(version=__version__),
        files_scanned=scanned,
        findings=findings,
        suppressed=suppressed,
        parse_issues=issues,
        fail_on=fail_on,
        gate=expected_gate(findings, issues, scanned, fail_on),
    )
