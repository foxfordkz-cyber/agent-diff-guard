"""Render `adg scan --format json` reports and the diffs they describe as one static HTML page.

The only input from agent-diff-guard is its JSON (schemas/audit_report.schema.json, schema 1.0);
this module does not import the package. The page has no external resources, and its
Content-Security-Policy forbids the browser from loading any.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from html import escape
from itertools import groupby, pairwise
from pathlib import Path
from typing import Any, Literal

ASSETS = Path(__file__).resolve().parent / "assets"
SCHEMA_VERSION = "1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

Json = dict[str, Any]


class ReportError(ValueError):
    """An input this page cannot show faithfully."""


@dataclass(frozen=True)
class Row:
    kind: Literal["same", "del", "add"]
    old: int | None  # 1-based line in the before file
    new: int | None  # 1-based line in the after file; adg reports these numbers
    text: str


@dataclass(frozen=True)
class FileView:
    path: str
    rows: tuple[Row, ...]


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    summary: str
    files: tuple[FileView, ...]
    report: Json
    raw_json: str


# ------------------------------------------------------------------ diff -> full before/after files


def split_lines(text: str) -> list[str]:
    """Lines as `ast` counts them. str.splitlines() also breaks on form feeds and U+2028."""
    lines = text.split("\n")
    return lines[:-1] if lines[-1] == "" else lines


def parse_diff(diff: str, before: Mapping[str, str]) -> tuple[FileView, ...]:
    """Every line of every changed file, not only the hunks: a finding may start on an unchanged
    line that is further from the change than the diff's context reaches."""
    if "\r" in diff:
        raise ReportError("the diff has CR line endings; record it with LF")
    lines = split_lines(diff)
    files: list[FileView] = []
    i = 0
    while i < len(lines):
        if not (lines[i].startswith("--- ") and lines[i + 1 : i + 2] and lines[i + 1].startswith("+++ ")):
            i += 1
            continue
        old_path, new_path = _path(lines[i][4:], "a/"), _path(lines[i + 1][4:], "b/")
        path = new_path or old_path
        if path is None or (old_path and new_path and old_path != new_path):
            raise ReportError(f"{old_path} -> {new_path}: renames are not supported; use `git diff --no-renames`")
        if old_path and old_path not in before:
            raise ReportError(f"{old_path}: the diff changes a file that is not in before/")
        rows, i = _file_rows(lines, i + 2, path, split_lines(before[old_path]) if old_path else [])
        files.append(FileView(path, tuple(rows)))
    headers = sum(line.startswith("diff --git ") for line in lines)
    if not files or headers > len(files):
        raise ReportError("the diff has an entry without text hunks (binary, empty or mode-only file)")
    return tuple(files)


def _path(raw: str, prefix: str) -> str | None:
    raw = raw.split("\t", 1)[0]
    if raw == "/dev/null":
        return None
    if raw.startswith('"'):
        raise ReportError(f"{raw}: quoted paths are not supported; use plain ASCII file names")
    return raw.removeprefix(prefix)


def _file_rows(lines: list[str], i: int, path: str, old: list[str]) -> tuple[list[Row], int]:
    rows: list[Row] = []
    old_no = new_no = 1

    def unchanged(until: int) -> None:
        nonlocal old_no, new_no
        while old_no < until:
            rows.append(Row("same", old_no, new_no, old[old_no - 1]))
            old_no, new_no = old_no + 1, new_no + 1

    while i < len(lines) and (m := HUNK.match(lines[i])):
        old_start, old_left = int(m[1]), int(m[2] or 1)
        new_start, new_left = int(m[3]), int(m[4] or 1)
        if old_start > len(old) + 1:
            raise ReportError(f"{path}: a hunk starts past the end of the before file")
        unchanged(old_start if old_left else old_start + 1)  # `-5,0` means "after line 5"
        if new_no != (new_start if new_left else new_start + 1):
            raise ReportError(f"{path}: the hunk at +{new_start} does not follow from the lines above it")
        i += 1
        while old_left or new_left:
            tag, text = (lines[i][:1], lines[i][1:]) if i < len(lines) else ("", "")
            if tag == "+" and new_left:
                rows.append(Row("add", None, new_no, text))
                new_no, new_left = new_no + 1, new_left - 1
            elif tag in (" ", "-") and old_left and old[old_no - 1 : old_no] == [text]:
                both = tag == " "
                rows.append(Row("same" if both else "del", old_no, new_no if both else None, text))
                old_no, old_left = old_no + 1, old_left - 1
                new_no, new_left = new_no + both, new_left - both
            elif tag != "\\":  # "\ No newline at end of file"
                raise ReportError(f"{path}: the diff does not apply to the before file (near old line {old_no})")
            i += 1
        if i < len(lines) and lines[i].startswith("\\"):
            i += 1
    unchanged(len(old) + 1)
    return rows, i


def after_lines(view: FileView) -> list[str]:
    return [r.text for r in view.rows if r.new is not None]


# ------------------------------------------------------------------ binding findings to lines


def load_report(raw: str) -> Json:
    report: Json = json.loads(raw)
    if report.get("schema_version") != SCHEMA_VERSION:
        raise ReportError(f"schema_version {report.get('schema_version')!r}: this page reads {SCHEMA_VERSION!r}")
    return report


def finding_id(case_id: str, finding: Json) -> str:
    return f"{case_id}-{finding['fingerprint'][:12]}"


def spans(finding: Json, lines: list[str]) -> Iterator[tuple[int, int, int]]:
    """(line, from, to) slices the finding covers. JSON columns are 1-based code points and
    end_column is exclusive, so they map onto str indices by subtracting one."""
    loc = finding["location"]
    first, last = loc["start_line"], loc["end_line"]
    if last > len(lines):
        raise ReportError(f"{loc['path']}:{last}: the report points past the end of the file")
    for no in range(first, last + 1):
        text = lines[no - 1]
        begin = len(text) - len(text.lstrip())
        end = len(text)
        if no == first and loc["start_column"] is not None:
            begin = loc["start_column"] - 1
        if no == last and loc["end_column"] is not None:
            end = loc["end_column"] - 1
        if not 0 <= begin <= end <= len(text):
            raise ReportError(f"{loc['path']}:{no}: the report's columns are outside the line")
        yield no, begin, end


def _code(text: str, marks: list[tuple[int, int, str, str]]) -> str:
    """`text` with each (from, to, id, severity) marked. Overlapping marks are cut into pieces."""
    cuts = sorted({0, len(text), *(m[0] for m in marks), *(m[1] for m in marks)})
    out = []
    for begin, end in pairwise(cuts):
        covering = [m for m in marks if m[0] <= begin and end <= m[1]]
        piece = escape(text[begin:end])
        out.append(f"<mark {_hit_attrs(covering)}>{piece}</mark>" if covering else piece)
    return "".join(out)


def _hit_attrs(marks: list[tuple[int, int, str, str]]) -> str:
    worst = min((m[3] for m in marks), key=SEVERITIES.index)
    return f'data-findings="{escape(" ".join(m[2] for m in marks))}" data-sev="{escape(worst)}"'


# ------------------------------------------------------------------ HTML


def prose(text: str) -> str:
    """Escaped text; `backticks` become <code>. An unpaired backtick leaves the text as it is."""
    parts = escape(text).split("`")
    if len(parts) % 2 == 0:
        return escape(text)
    return "".join(f"<code>{p}</code>" if i % 2 else p for i, p in enumerate(parts))


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def place(finding: Json) -> str:
    loc = finding["location"]
    end = f"-{loc['end_line']}" if loc["end_line"] != loc["start_line"] else ""
    return f"{loc['path']}:{loc['start_line']}{end}"


def _badge(severity: str) -> str:
    return f'<span class="sev" data-sev="{escape(severity)}">{escape(severity)}</span>'


def _gate(gate: str) -> str:
    return f'<span class="gate" data-gate="{escape(gate)}">{escape(gate.upper())}</span>'


def _article(case_id: str, f: Json) -> str:
    loc = f["location"]
    ident = finding_id(case_id, f)
    data = {
        "case": case_id,
        "rule": f["rule_id"],
        "severity": f["severity"],
        "fingerprint": f["fingerprint"],
        "path": loc["path"],
        "start-line": loc["start_line"],
        "end-line": loc["end_line"],
    }
    attrs = " ".join(f'data-{k}="{escape(str(v))}"' for k, v in data.items())
    return (
        f'<article class="finding" id="{ident}" tabindex="-1" aria-labelledby="{ident}-h" {attrs}>'
        f'<h4 id="{ident}-h">{_badge(f["severity"])} <span class="rule-id">{escape(f["rule_id"])}</span> '
        f'<span class="rule-name">{escape(f["rule_name"])}</span></h4>'
        f'<p class="message">{prose(f["message"])}</p>'
        f'<p class="where"><span class="place">{escape(place(f))}</span>'
        f'<span>confidence <span class="confidence">{f["confidence"]}</span></span></p></article>'
    )


def _line(row: Row, side: Literal["before", "after"], marks: list[tuple[int, int, str, str]]) -> str:
    number = row.old if side == "before" else row.new
    sign = {"same": " ", "del": "-", "add": "+"}[row.kind]
    hit = f" {_hit_attrs(marks)}" if marks else ""
    return (
        f'<div class="line {row.kind}" data-side="{side}" data-line="{number}"{hit}>'
        f'<span class="num">{number}</span><span class="sign">{sign}</span>'
        f"<code>{_code(row.text, marks)}</code></div>"
    )


def _file(case_id: str, view: FileView, findings: list[Json]) -> str:
    lines = after_lines(view)
    marks: dict[int, list[tuple[int, int, str, str]]] = {}
    notes: dict[int, list[str]] = {}
    for f in findings:
        for no, begin, end in spans(f, lines):
            marks.setdefault(no, []).append((begin, end, finding_id(case_id, f), f["severity"]))
        notes.setdefault(f["location"]["end_line"], []).append(_article(case_id, f))

    def after(row: Row) -> str:
        assert row.new is not None  # noqa: S101 - only called for rows that exist in the after file
        return _line(row, "after", marks.get(row.new, [])) + "".join(notes.get(row.new, []))

    out = []
    for changed, group in groupby(view.rows, key=lambda r: r.kind != "same"):
        rows = list(group)
        old = "".join(_line(r, "before", []) for r in rows if r.old is not None)
        new = "".join(after(r) for r in rows if r.new is not None)
        if changed:
            sides = f'<div class="side before">{old}</div><div class="side after">{new}</div>'
            out.append(f'<div class="chunk change">{sides}</div>')
            continue
        # Unchanged code is read out once. A note under an unchanged line starts a new chunk, so
        # that the two sides stay level below it.
        for block in _split_after_notes(rows, notes):
            old = "".join(_line(r, "before", []) for r in block)
            new = "".join(after(r) for r in block)
            out.append(
                f'<div class="chunk same"><div class="side before" aria-hidden="true">{old}</div>'
                f'<div class="side after">{new}</div></div>'
            )
    return (
        f'<div class="file" data-path="{escape(view.path)}"><h3>{escape(view.path)}</h3>'
        '<div class="sides" aria-hidden="true"><span>Before</span><span>After</span></div>'
        f"{''.join(out)}</div>"
    )


def _split_after_notes(rows: list[Row], notes: Mapping[int, object]) -> Iterator[list[Row]]:
    block: list[Row] = []
    for row in rows:
        block.append(row)
        if row.new in notes:
            yield block
            block = []
    if block:
        yield block


def _section(case: Case) -> str:
    report = case.report
    shown = {v.path for v in case.files}
    by_path: dict[str, list[Json]] = {}
    for f in report["findings"]:
        by_path.setdefault(f["location"]["path"], []).append(f)
    if missing := sorted(by_path.keys() - shown):
        raise ReportError(f"{case.id}: findings in files the diff does not contain: {', '.join(missing)}")
    issues = "".join(
        f'<li data-path="{escape(p["path"])}"><b>{escape(p["path"])}{":" + str(p["line"]) if p["line"] else ""}</b> '
        f"<span>{escape(p['message'])}</span></li>"
        for p in report["parse_issues"]
    )
    issues = f'<div class="issues"><p>Not fully analysed:</p><ul>{issues}</ul></div>' if issues else ""
    clean = "" if report["findings"] else '<p class="none">adg reported no findings for this diff.</p>'
    return (
        f'<section class="case" id="{case.id}" data-case="{case.id}" data-gate="{escape(report["gate"])}">'
        f'<div class="case-head"><h2>{escape(case.title)}</h2>{_gate(report["gate"])}</div>'
        f'<p class="summary">{prose(case.summary)}</p>{clean}{issues}'
        f"{''.join(_file(case.id, v, by_path.get(v.path, [])) for v in case.files)}"
        f'<details class="raw"><summary>JSON from adg</summary><pre tabindex="0">{escape(case.raw_json)}</pre>'
        "</details></section>"
    )


def _overview(cases: Iterable[Case]) -> str:
    rows = []
    for c in cases:
        n = len(c.report["findings"])
        counts = [(s, sum(f["severity"] == s for f in c.report["findings"])) for s in SEVERITIES]
        detail = ", ".join(f"{k} {s}" for s, k in counts if k)
        rows.append(
            f'<tr data-case="{c.id}"><th scope="row"><a href="#{c.id}">{escape(c.title)}</a></th>'
            f"<td>{_gate(c.report['gate'])}</td>"
            f'<td><span class="count">{n}</span>{f" ({detail})" if detail else ""}</td>'
            f'<td class="scanned">{len(c.report["files_scanned"])}</td></tr>'
        )
    return (
        '<table class="overview"><caption class="vh">Result for each diff</caption><thead><tr>'
        '<th scope="col">Diff</th><th scope="col">Gate</th><th scope="col">Findings</th>'
        f'<th scope="col">Files scanned</th></tr></thead><tbody>{"".join(rows)}</tbody></table>'
    )


def _index(cases: Iterable[Case]) -> str:
    rows = "".join(
        f'<tr data-finding="{finding_id(c.id, f)}"><td>{_badge(f["severity"])}</td>'
        f'<td class="rule"><span class="rule-id">{escape(f["rule_id"])}</span> {escape(f["rule_name"])}</td>'
        f'<td><a href="#{finding_id(c.id, f)}">{escape(place(f))}</a></td>'
        f'<td class="snippet"><code>{escape(f["location"]["snippet"] or "")}</code></td></tr>'
        for c in cases
        for f in c.report["findings"]
    )
    return (
        '<table class="index"><thead><tr><th scope="col">Severity</th><th scope="col">Rule</th>'
        f'<th scope="col">Location</th><th scope="col">Code</th></tr></thead><tbody>{rows}</tbody></table>'
    )


def _select(name: str, label: str, every: str, options: Iterable[tuple[str, str]]) -> str:
    items = "".join(f'<option value="{escape(v)}">{escape(t)}</option>' for v, t in options)
    return (
        f'<label class="field"><span>{label}</span>'
        f'<select name="{name}"><option value="">{every}</option>{items}</select></label>'
    )


def _filters(cases: tuple[Case, ...]) -> str:
    findings = [f for c in cases for f in c.report["findings"]]
    rules = sorted({(f["rule_id"], f["rule_name"]) for f in findings})
    present = [s for s in SEVERITIES if any(f["severity"] == s for f in findings)]
    return (
        '<form id="filters" class="filters" aria-label="Filter findings" autocomplete="off" hidden>'
        + _select("case", "Diff", "All diffs", [(c.id, c.title) for c in cases])
        + _select("rule", "Rule", "All rules", [(r, f"{r} {n}") for r, n in rules])
        + _select("severity", "Severity", "All severities", [(s, s) for s in present])
        + '<label class="field search"><span>Text</span><input type="search" name="q" '
        'spellcheck="false" placeholder="message, code or path"></label>'
        '<button type="button" id="clear">Clear filters</button>'
        '<button type="button" id="keys-open">Keyboard shortcuts</button>'
        '<p id="status" role="status"></p></form>'
    )


KEYS = (
    ("j", "Next finding on the page"),
    ("k", "Previous finding on the page"),
    ("/", "Go to the text filter"),
    ("Esc", "Clear all filters"),
    ("?", "Show this list"),
)


def _keys_dialog() -> str:
    rows = "".join(f'<tr><th scope="row"><kbd>{k}</kbd></th><td>{t}</td></tr>' for k, t in KEYS)
    return (
        '<dialog id="keys" aria-labelledby="keys-h"><h2 id="keys-h">Keyboard shortcuts</h2>'
        f"<table><tbody>{rows}</tbody></table>"
        '<label class="toggle"><input type="checkbox" id="keys-on" checked> Use single-key shortcuts</label>'
        '<form method="dialog"><button>Close</button></form></dialog>'
    )


def _csp_hash(text: str) -> str:
    return f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"


def render(title: str, intro: str, cases: tuple[Case, ...]) -> str:
    if len({finding_id(c.id, f) for c in cases for f in c.report["findings"]}) != sum(
        len(c.report["findings"]) for c in cases
    ):
        raise ReportError("two findings share an id")
    css = (ASSETS / "report.css").read_text(encoding="utf-8")
    js = (ASSETS / "report.js").read_text(encoding="utf-8")
    csp = (
        f"default-src 'none'; style-src {_csp_hash(css)}; script-src {_csp_hash(js)}; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )
    tools = sorted({f"{c.report['tool']['name']} {c.report['tool']['version']}" for c in cases})
    fail_on = sorted({c.report["fail_on"] for c in cases})
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{escape(title)}</title>
<link rel="icon" href="data:,">
<style>{css}</style>
</head>
<body>
<a class="skip" href="#findings">Skip to findings</a>
<header>
<h1>{escape(title)}</h1>
<p class="intro">{prose(intro)}</p>
{_overview(cases)}
<p class="legend"><b>FAIL</b>: a finding at or above <code class="fail-on">{escape(", ".join(fail_on))}</code>.
<b>WARN</b>: only findings below it, or a file that could not be analysed. <b>PASS</b>: neither.</p>
</header>
<main>
<h2 id="findings" tabindex="-1">Findings</h2>
{_filters(cases)}
{_index(cases)}
<p id="empty" hidden>No finding matches these filters.</p>
{"".join(_section(c) for c in cases)}
</main>
<footer><p>Made from the JSON output of <span class="tool">{escape(", ".join(tools))}</span>.
Line numbers in findings refer to the After side. No finding means that no rule matched; it does not
prove that the code is correct.</p></footer>
{_keys_dialog()}
<script>{js}</script>
</body>
</html>
"""
