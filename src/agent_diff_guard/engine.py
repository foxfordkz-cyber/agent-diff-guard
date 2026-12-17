"""Scan orchestration: parse diff -> parse files -> run rules -> scope filter -> dedupe -> sort."""

from __future__ import annotations

import ast
import time
from collections.abc import Sequence

from agent_diff_guard.diff_parser import parse_unified_diff
from agent_diff_guard.models import FileDiff, Finding, ParseIssue, ScanResult
from agent_diff_guard.project import ProjectContext, load_project
from agent_diff_guard.rules import ALL_RULES, Rule, RuleContext, RuleHit
from agent_diff_guard.sources import FileSource

__all__ = ["scan"]

NO_MANIFEST_NOTE = (
    "ADG003 hallucinated-import disabled: no pyproject.toml or requirements*.txt found"
)


def scan(diff_text: str, source: FileSource, *, rules: Sequence[Rule] = ALL_RULES) -> ScanResult:
    """Run the deterministic rules over the Python files a unified diff touches.

    Raises ``DiffParseError`` for a malformed diff. Per-file problems (missing file,
    syntax error, internal rule error) become ``ParseIssue`` entries instead.
    """
    started = time.perf_counter()
    file_diffs = [f for f in parse_unified_diff(diff_text) if _is_scannable(f)]
    project = load_project(source)
    findings: dict[tuple[str, str, int], Finding] = {}
    issues: list[ParseIssue] = []
    scanned = 0

    for file_diff in file_diffs:
        added = file_diff.added_lines
        if not added:
            continue
        ctx = _context(file_diff.path, source, project, issues)
        if ctx is None:
            continue
        scanned += 1
        for rule in rules:
            try:
                hits = list(rule.check(ctx))
            except Exception as exc:  # a rule bug must not abort the scan
                issues.append(
                    ParseIssue(file_diff.path, None, f"{rule.id} internal error: {exc!r}")
                )
                continue
            for hit in hits:
                if _in_scope(hit, added):
                    finding = _finding(rule, ctx, hit)
                    existing = findings.get(finding.key)
                    if existing is None or finding.severity > existing.severity:
                        findings[finding.key] = finding

    notes = () if project.has_manifest or not _uses(rules, "ADG003") else (NO_MANIFEST_NOTE,)
    ordered = sorted(findings.values(), key=lambda f: (-f.severity.rank, f.path, f.line, f.rule_id))
    return ScanResult(
        findings=tuple(ordered),
        parse_issues=tuple(issues),
        notes=notes,
        files_scanned=scanned,
        duration_ms=(time.perf_counter() - started) * 1000,
    )


def _is_scannable(file_diff: FileDiff) -> bool:
    return (
        file_diff.status != "deleted" and not file_diff.is_binary and file_diff.path.endswith(".py")
    )


def _context(
    path: str, source: FileSource, project: ProjectContext, issues: list[ParseIssue]
) -> RuleContext | None:
    text = source.read(path)
    if text is None:
        issues.append(ParseIssue(path, None, "file not found"))
        return None
    try:
        module = ast.parse(text, filename=path)
    except SyntaxError as exc:
        issues.append(ParseIssue(path, exc.lineno, f"syntax error: {exc.msg}"))
        return None
    return RuleContext(path, module, tuple(text.splitlines()), project)


def _in_scope(hit: RuleHit, added: frozenset[int]) -> bool:
    node = hit.scope or hit.node
    start = getattr(node, "lineno", None)
    if start is None:
        return False
    end = getattr(node, "end_lineno", None) or start
    return any(start <= line <= end for line in added)


def _finding(rule: Rule, ctx: RuleContext, hit: RuleHit) -> Finding:
    line: int = getattr(hit.node, "lineno", 1)
    return Finding(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        path=ctx.path,
        line=line,
        end_line=getattr(hit.node, "end_lineno", None) or line,
        col=getattr(hit.node, "col_offset", 0) + 1,
        message=hit.message,
        snippet=ctx.snippet(hit.node),
    )


def _uses(rules: Sequence[Rule], rule_id: str) -> bool:
    return any(r.id == rule_id for r in rules)
