"""Orchestration: diff -> post-images -> ast -> detectors -> diff-scope filter -> AuditReport."""

from __future__ import annotations

import ast
import contextlib
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Protocol

from agent_diff_guard import __version__, recovery
from agent_diff_guard.detectors import DETECTORS, Hit, Module
from agent_diff_guard.diff_parser import parse_unified_diff
from agent_diff_guard.models import (
    AuditReport,
    Finding,
    ParseIssue,
    Severity,
    SourceSpan,
    ToolInfo,
    expected_gate,
)
from agent_diff_guard.project import ProjectContext, is_manifest
from agent_diff_guard.rules import RULES


class FileSource(Protocol):
    def read(self, path: str) -> str | None:
        """Post-image text of `path`, or None if it does not exist."""

    def project_files(self) -> Mapping[str, str]:
        """Manifests (with text) and top-level module paths (text may be empty) for ProjectContext."""

    def sibling_modules(self, path: str) -> frozenset[str]:
        """Modules importable by bare name next to `path` (script dir / pytest rootdir semantics)."""


def _modules_next_to(path: str, paths: Iterable[str]) -> frozenset[str]:
    """`tests/conftest.py`, `tests/helpers/x.py` -> {'conftest', 'helpers'} for a file in tests/."""
    parent = PurePosixPath(path).parent
    names = set()
    for p in map(PurePosixPath, paths):
        if p.suffix == ".py" and p.parent == parent:
            names.add(p.stem)
        elif p.suffix == ".py" and p.parent.parent == parent:
            names.add(p.parent.name)
    return frozenset(names)


class MemorySource:
    def __init__(self, files: Mapping[str, str]) -> None:
        self.files = files

    def read(self, path: str) -> str | None:
        return self.files.get(path)

    def project_files(self) -> Mapping[str, str]:
        return self.files

    def sibling_modules(self, path: str) -> frozenset[str]:
        return _modules_next_to(path, self.files)


class DirSource:
    """Reads the post-image from a work tree (`adg scan --base` diffs against the work tree)."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def read(self, path: str) -> str | None:
        target = self.root / path
        return target.read_bytes().decode("utf-8", errors="replace") if target.is_file() else None

    def project_files(self) -> Mapping[str, str]:
        out: dict[str, str] = {}
        for base in (self.root, self.root / "src"):
            if not base.is_dir():
                continue
            for entry in base.iterdir():
                rel = entry.relative_to(self.root).as_posix()
                if entry.is_file() and (entry.suffix == ".py" or is_manifest(rel)):
                    out[rel] = entry.read_text(encoding="utf-8", errors="replace") if is_manifest(rel) else ""
                elif entry.is_dir() and not entry.name.startswith(".") and any(entry.glob("*.py")):
                    out[f"{rel}/__init__.py"] = ""
        req_dir = self.root / "requirements"
        if req_dir.is_dir():
            for entry in req_dir.glob("*.txt"):
                out[entry.relative_to(self.root).as_posix()] = entry.read_text(encoding="utf-8", errors="replace")
        return out

    def sibling_modules(self, path: str) -> frozenset[str]:
        directory = (self.root / path).parent
        found = [p.relative_to(self.root).as_posix() for p in (*directory.glob("*.py"), *directory.glob("*/*.py"))]
        return _modules_next_to(path, found)


RECOVERED_PENALTY = 0.15
NOT_FOUND = "post-image not found"
BOM = "\ufeff"  # valid at the start of a Python file, but ast.parse(str) rejects it


def line_ranges(lines: frozenset[int]) -> str:
    """{3, 4, 5, 9} -> 'lines 3-5, 9'."""
    out: list[str] = []
    for n in sorted(lines):
        if out and out[-1].split("-")[-1] == str(n - 1):
            out[-1] = f"{out[-1].split('-')[0]}-{n}"
        else:
            out.append(str(n))
    return ("line " if len(lines) == 1 else "lines ") + ", ".join(out)


def _column(line: str, byte_offset: int) -> int:
    """ast columns are UTF-8 byte offsets; SARIF and our model use 1-based code points."""
    return len(line.encode()[:byte_offset].decode(errors="ignore")) + 1


def _to_finding(hit: Hit, path: str, lines: list[str]) -> tuple[Finding, str]:
    node = hit.node
    start = node.lineno
    end = node.end_lineno or start
    text = lines[start - 1] if start <= len(lines) else ""
    snippet = text.strip()
    if hit.redact:  # the secret must not reach snippets or fingerprints
        snippet = snippet.replace(hit.redact, f"<REDACTED len={len(hit.redact)}>")
        text = text.replace(hit.redact, "<REDACTED>")
    end_text = lines[end - 1] if end <= len(lines) else ""
    end_col = node.end_col_offset
    meta = RULES[hit.rule_id]
    finding = Finding(
        rule_id=hit.rule_id,
        rule_name=meta.name,
        severity=hit.severity,
        confidence=hit.confidence,
        message=hit.message,
        location=SourceSpan(
            path=path,
            start_line=start,
            end_line=end,
            start_column=_column(text, node.col_offset),
            end_column=_column(end_text, end_col) if end_col is not None else None,
            snippet=snippet[:200] or None,
        ),
        fingerprint="0" * 32,  # set once findings are ordered
    )
    return finding, text


def scan(diff_text: str, source: FileSource, *, fail_on: Severity = Severity.HIGH) -> AuditReport:
    project = ProjectContext.from_files(source.project_files())
    found: dict[tuple[str, str, int], tuple[Finding, str]] = {}
    issues: list[ParseIssue] = []
    scanned: list[str] = []
    for fd in parse_unified_diff(diff_text):
        if fd.status == "deleted" or fd.is_binary or not fd.path.endswith(".py") or not fd.added_lines:
            continue
        text = source.read(fd.path)
        if text is None:
            issues.append(ParseIssue(path=fd.path, message=NOT_FOUND))
            continue
        text = text.removeprefix(BOM)
        try:
            tree, recovered = recovery.parse(text, filename=fd.path)
        except SyntaxError as exc:
            issues.append(ParseIssue(path=fd.path, line=exc.lineno or None, message=f"syntax error: {exc.msg}"))
            continue
        replaced: frozenset[int] = frozenset()
        if recovered is not None:
            replaced = recovered.replaced
            issues.append(
                ParseIssue(
                    path=fd.path,
                    line=recovered.error_line or None,
                    message=f"syntax error: {recovered.error_msg}; {len(replaced)} line(s) skipped "
                    f"({line_ranges(replaced)}), the rest of the file was checked",
                )
            )
        scanned.append(fd.path)
        base = None
        if (pre := fd.pre_image(text)) is not None:
            with contextlib.suppress(SyntaxError, ValueError):
                base = ast.parse(pre.removeprefix(BOM))
        module = Module.build(fd.path, tree, project, source.sibling_modules(fd.path), base)
        lines = recovery.NEWLINE.split(text)  # numbered as ast numbers them, unlike splitlines()
        added = fd.added_lines
        for detector in DETECTORS:
            for hit in detector(module):
                start = hit.node.lineno
                end = hit.node.end_lineno or start
                if not any(n in added for n in range(start, end + 1)):
                    continue  # the diff did not touch this code
                if replaced and any(n in replaced for n in range(start, end + 1)):
                    continue  # the node holds replaced lines, so it may not mean what the author wrote
                finding, text_line = _to_finding(hit, fd.path, lines)
                if replaced:  # ARCHITECTURE_SPEC.md section 2: -0.15 on a recovered parse
                    conf = max(0.0, round(finding.confidence - RECOVERED_PENALTY, 2))
                    finding = finding.model_copy(update={"confidence": conf})
                key = (finding.rule_id.value, fd.path, start)
                if key not in found or found[key][0].severity.rank < finding.severity.rank:
                    found[key] = (finding, text_line)

    ordered = sorted(found.values(), key=lambda ft: (ft[0].location.path, ft[0].location.start_line, ft[0].rule_id))
    seen: Counter[tuple[str, str, str]] = Counter()
    findings: list[Finding] = []
    for finding, text_line in ordered:
        k = (finding.rule_id.value, finding.location.path, " ".join(text_line.split()))
        fp = Finding.make_fingerprint(*k, seen[k])
        seen[k] += 1
        findings.append(finding.model_copy(update={"fingerprint": fp}))
    findings.sort(key=lambda f: (-f.severity.rank, f.location.path, f.location.start_line, f.rule_id))
    return AuditReport(
        tool=ToolInfo(version=__version__),
        files_scanned=scanned,
        findings=findings,
        parse_issues=issues,
        fail_on=fail_on,
        gate=expected_gate(findings, issues, fail_on),
    )
