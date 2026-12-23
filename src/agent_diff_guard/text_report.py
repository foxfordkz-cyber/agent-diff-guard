"""The text reports: one line per finding (default), or the changed code and advice (`--explain`).

Both are pure functions of their arguments: no clock, no absolute path, no terminal width, so the
same diff gives the same bytes on every machine. Decoration is ASCII for the same reason.
"""

from __future__ import annotations

from collections.abc import Mapping

from agent_diff_guard import recovery
from agent_diff_guard.engine import BOM, NOT_FOUND, FileSource, line_ranges
from agent_diff_guard.models import AuditReport, Finding, ParseIssue, RuleId
from agent_diff_guard.rules import RULES

MAX_CODE_LINES = 8  # per finding; a shadowed class can span hundreds of added lines
MAX_CODE_WIDTH = 160
HIDDEN = "<hidden: ADG006 reports a value on this line>"


def _finding_line(f: Finding) -> str:
    return f"{f.location.path}:{f.location.start_line}  {f.rule_id.value} {f.severity.value:<8} {f.message}"


def _summary(report: AuditReport) -> str:
    return (
        f"findings: {len(report.findings)}, files scanned: {len(report.files_scanned)}, "
        f"gate: {report.gate.upper()} (fail-on: {report.fail_on.value})"
    )


def render_text(report: AuditReport) -> str:
    lines = [_finding_line(f) for f in report.findings]
    lines += [f"{p.path}: not analysed ({p.message})" for p in report.parse_issues]
    lines.append(_summary(report))
    return "\n".join(lines)


def _visible(text: str) -> str:
    """Escape what a terminal would hide or act on (control characters, zero-width and bidi marks)."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _code(finding: Finding, changed: list[int], source: list[str], hidden: frozenset[int]) -> list[str]:
    """The first line of the reported code and the lines the diff added to it, marked `+`."""
    start = finding.location.start_line
    wanted = sorted({start, *changed})
    shown = [n for n in wanted[:MAX_CODE_LINES] if n <= len(source)]
    width = len(str(shown[-1])) if shown else 0
    out: list[str] = []
    for i, n in enumerate(shown):
        if i and n > shown[i - 1] + 1:
            out.append(f"      {'':>{width}} | ...")
        code = HIDDEN if n in hidden else _visible(source[n - 1].rstrip().expandtabs(4))
        if len(code) > MAX_CODE_WIDTH:
            code = code[:MAX_CODE_WIDTH] + "..."
        out.append(f"    {'+' if n in changed else ' '} {n:>{width}} | {code}".rstrip())
    if len(wanted) > MAX_CODE_LINES:
        out.append(f"      {'':>{width}} | ... {len(wanted) - MAX_CODE_LINES} more")
    return out


def _issue_lines(p: ParseIssue) -> list[str]:
    where = f"{p.path}:{p.line}" if p.line else p.path
    out = [_visible(f"{where}  {p.message}")]
    if p.message == NOT_FOUND:
        out.append("    The diff names this file, but it is not under --root: point --root at the changed files.")
    return out


def _rule_lines(rule_id: RuleId) -> list[str]:
    meta = RULES[rule_id]
    out = [f"{meta.id.value} {meta.name}: {meta.title}"]
    if meta.why:
        out.append(f"  Why:  {meta.why}")
    if meta.fix:
        out.append(f"  Fix:  {meta.fix}")
    out.append(f"  Docs: {meta.help_uri}")
    return out


def render_explained(report: AuditReport, added: Mapping[str, frozenset[int]], source: FileSource) -> str:
    """Findings that fail the gate first, each group by path and line; then every rule once.

    `added` holds the line numbers the diff adds to each path. `path:line` stays the line the JSON
    output reports, where the code starts; `changed:` is the part of it the diff touched.
    """
    texts: dict[str, list[str]] = {}
    for path in {f.location.path for f in report.findings}:
        texts[path] = recovery.NEWLINE.split((source.read(path) or "").removeprefix(BOM))
    secrets: dict[str, set[int]] = {}  # the report redacts these values, so the code must not show them
    for f in report.findings:
        if f.rule_id is RuleId.HARDCODED_SECRET:
            span = range(f.location.start_line, f.location.end_line + 1)
            secrets.setdefault(f.location.path, set()).update(span)

    def block(f: Finding) -> str:
        loc = f.location
        changed = [n for n in range(loc.start_line, loc.end_line + 1) if n in added.get(loc.path, ())]
        hidden = frozenset(secrets.get(loc.path, ()))
        lines = [_visible(_finding_line(f)), f"    changed: {line_ranges(frozenset(changed))}"]
        return "\n".join(lines + _code(f, changed, texts[loc.path], hidden))

    ordered = sorted(report.findings, key=lambda f: (f.location.path, f.location.start_line, f.rule_id))
    failing = [f for f in ordered if f.severity.rank >= report.fail_on.rank]
    passing = [f for f in ordered if f.severity.rank < report.fail_on.rank]
    blocks: list[str] = []
    if failing:
        blocks += [f"== Fails the gate ({len(failing)}) ==", *map(block, failing)]
    if passing:
        blocks += [f"== Below the gate ({len(passing)}) ==", *map(block, passing)]
    if report.parse_issues:
        issues = sorted(report.parse_issues, key=lambda p: (p.path, p.line or 0))
        blocks += [f"== Not fully checked ({len(issues)}) ==", *("\n".join(_issue_lines(p)) for p in issues)]
    if ordered:
        rules = sorted({f.rule_id for f in ordered})
        blocks += [f"== Rules ({len(rules)}) ==", *("\n".join(_rule_lines(r)) for r in rules)]
    return "\n\n".join([*blocks, _summary(report)])
