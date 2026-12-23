"""python -m pytest examples/offline-report

Nothing is mocked: the hard cases below are built, scanned by the real CLI, rendered and verified.
"""
# ruff: noqa: S101

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest
from build import build
from render import ReportError, after_lines, load_report, parse_diff
from verify import Truth, check_page, truths_for

from agent_diff_guard.models import AuditReport

HERE = Path(__file__).resolve().parent
PAGE = (HERE / "report.html").read_text(encoding="utf-8")
MANIFEST = '[project]\nname = "t"\nversion = "0"\ndependencies = ["requests"]\n'


@pytest.fixture(scope="module")
def truths() -> dict[str, Truth]:
    return truths_for(HERE)


# ------------------------------------------------------------------ the committed page


def test_committed_files_are_up_to_date() -> None:
    for path, text in build().items():
        assert path.read_text(encoding="utf-8") == text, f"{path.name}: run build.py"


def test_committed_page_matches_a_fresh_scan(truths: dict[str, Truth]) -> None:
    assert check_page(PAGE, truths) == []


def test_reports_follow_the_json_contract(truths: dict[str, Truth]) -> None:
    gates = {k: AuditReport.model_validate_json(t.committed).gate for k, t in truths.items()}
    assert gates == {"blocking-async": "fail", "swallowed-exceptions": "warn", "clean-control": "pass"}
    # An empty report proves nothing unless the file was scanned and the diff adds code.
    clean = truths["clean-control"]
    assert clean.report["files_scanned"] == ["notify/outbox.py"]
    assert len(clean.added["notify/outbox.py"]) > 10


# ------------------------------------------------------------------ the verifier notices damage


LINE_4 = '<div class="line {}" data-side="after" data-line="4">'


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ('data-severity="high"', 'data-severity="low"', "data-severity is 'low'"),
        ('data-sev="high">high</span>', 'data-sev="low">low</span>', "severity differs"),
        ('data-sev="high"><span class="num">17', 'data-sev="low"><span class="num">17', "severity colour of <div>"),
        ('data-sev="high">time.sleep', 'data-sev="low">time.sleep', "severity colour of <mark>"),
        ('data-gate="warn">WARN</span>', 'data-gate="pass">PASS</span>', "gate: page has"),
        ('<span class="confidence">0.95', '<span class="confidence">0.96', "confidence: page has 0.96"),
        ("blocks the event loop", "may block the event loop", "message: page has"),
        ("status/poller.py:32<", "status/poller.py:31<", "location text"),
        ('<span class="num">32</span>', '<span class="num">33</span>', "location text"),
        ('data-line="32" data-findings', 'data-line="32" data-was', "marked rows must exist"),
        (">time.sleep(2**attempt)</mark>", ">time.sleep(</mark>2**attempt)", "'end_column': 20"),
        (">cwd=job_dir,</mark>", ">cwd=</mark>job_dir,", "line 18 is only partly marked"),
        ("await asyncio.sleep(2**attempt)", "await asyncio.sleep(attempt)", "before text"),
        (LINE_4.format("add"), LINE_4.format("same"), "changed lines in after"),
        ('<span class="count">0', '<span class="count">1', "number of findings"),
        ('<td class="scanned">1', '<td class="scanned">2', "files scanned"),
        ("&quot;confidence&quot;: 0.95", "&quot;confidence&quot;: 0.9", "embedded JSON"),
        ("agent-diff-guard 0.1.0</span>", "agent-diff-guard 0.2.0</span>", "tool is"),
        ("<header>", '<header><img src="https://example.invalid/pixel.png">', "<img> can load"),
        ("<header>", '<header><a href="https://example.invalid/">x</a>', "not a link inside this page"),
        ("color-scheme: light dark;", "background: url(//example.invalid/x.png);", "style sheet loads"),
        ('"use strict";', '"use strict"; fetch("//example.invalid");', "script uses fetch"),
        ("default-src 'none'", "default-src *", "Content-Security-Policy is"),
        ("</main>", "", "</body> closes <main>"),
    ],
)
def test_verifier_reports_a_changed_page(truths: dict[str, Truth], old: str, new: str, reason: str) -> None:
    assert old in PAGE
    problems = check_page(PAGE.replace(old, new, 1), truths)
    assert any(reason in p for p in problems), problems


def test_verifier_reports_a_missing_a_moved_and_an_extra_note(truths: dict[str, Truth]) -> None:
    start = PAGE.index('<article class="finding"')
    end = PAGE.index("</article>", start) + len("</article>")
    note, without = PAGE[start:end], PAGE[:start] + PAGE[end:]
    assert check_page(without, truths)
    assert check_page(without.replace('<div class="line add"', note + '<div class="line add"', 1), truths)
    assert check_page(PAGE[:end] + note + PAGE[end:], truths)


# ------------------------------------------------------------------ building other cases


def _git(cwd: Path, *args: str) -> str:
    argv = ["git", "-c", "core.autocrlf=false", "-c", "user.name=t", "-c", "user.email=t@localhost", *args]
    return subprocess.run(argv, cwd=cwd, check=True, capture_output=True, timeout=60).stdout.decode()  # noqa: S603


def _write(root: Path, files: Mapping[str, str]) -> None:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())


def _example(
    here: Path,
    before: Mapping[str, str],
    after: Mapping[str, str | None],
    gate: str,
    findings: list[tuple[str, str, int]],
) -> tuple[str, dict[str, Truth]]:
    """Record a real `git diff`, build an example folder that holds only this case, and verify it."""
    case, repo = here / "cases" / "t", here / "repo"
    before = {"pyproject.toml": MANIFEST, **before}
    _write(case / "before", before)
    _write(repo, before)
    _git(repo, "init", "--quiet")
    _git(repo, "add", "-A")
    _git(repo, "commit", "--quiet", "-m", "before")
    _write(repo, {k: v for k, v in after.items() if v is not None})
    for rel in (k for k, v in after.items() if v is None):
        (repo / rel).unlink()
    _git(repo, "add", "-A")
    (case / "change.diff").write_bytes(_git(repo, "diff", "--cached", "--no-color", "--no-renames").encode())
    meta = {"id": "t", "title": "T", "summary": "S", "expect": {"gate": gate, "findings": findings}}
    (here / "cases.json").write_text(json.dumps({"title": "T", "intro": "I", "cases": [meta]}), encoding="utf-8")
    outputs = build(here)
    (here / "reports").mkdir()
    for path, text in outputs.items():
        path.write_bytes(text.encode())
    page, truths = outputs[here / "report.html"], truths_for(here)
    assert check_page(page, truths) == []
    return page, truths


def test_columns_count_code_points_not_bytes(tmp_path: Path) -> None:
    code = 'import time\n\n\nasync def f():\n    print("naïve 🙂 日本"); time.sleep(1); print("é")\n'
    page, truths = _example(tmp_path, {}, {"m.py": code}, "fail", [("ADG002", "m.py", 5)])
    assert truths["t"].report["findings"][0]["location"]["start_column"] == 26
    assert ">time.sleep(1)</mark>; print(" in page


def test_overlapping_findings_on_one_line(tmp_path: Path) -> None:
    code = "async def f(p):\n    return eval(open(p).read())\n"
    page, _ = _example(tmp_path, {}, {"m.py": code}, "fail", [("ADG002", "m.py", 2), ("ADG010", "m.py", 2)])
    assert ">eval(</mark><mark " in page  # the outer call is cut where the inner one starts
    assert page.count("<article ") == 2


def test_two_rules_on_the_same_call(tmp_path: Path) -> None:
    code = "import requests\n\n\nasync def f(u):\n    return requests.get(u)\n"
    _example(tmp_path, {}, {"m.py": code}, "fail", [("ADG002", "m.py", 5), ("ADG008", "m.py", 5)])


def test_finding_that_starts_outside_the_hunk(tmp_path: Path) -> None:
    args = "".join(f"        {n},\n" for n in range(12))
    head = "import subprocess\n\n\nasync def f(run):\n    subprocess.run(\n        [\n"
    before = f"{head}{args}        ],\n        timeout=1,\n    )\n    return 1\n"
    after = before.replace("timeout=1", "timeout=2")
    page, truths = _example(tmp_path, {"m.py": before}, {"m.py": after}, "fail", [("ADG002", "m.py", 5)])
    assert truths["t"].added["m.py"] == {20}
    assert "subprocess.run(" not in (tmp_path / "cases/t/change.diff").read_text(encoding="utf-8")
    assert page.count('data-side="after"') == 22


def test_source_text_cannot_become_markup(tmp_path: Path) -> None:
    code = 'async def f():\n    return open("</code><script>alert(1)</script>&amp;`")\n'
    page, _ = _example(tmp_path, {}, {"m.py": code}, "warn", [("ADG002", "m.py", 2)])
    assert page.count("<script>") == 1


def test_added_deleted_and_changed_files(tmp_path: Path) -> None:
    before = {"gone.py": "a = 1\nb = 2\n", "kept.py": "x = 1\n\n\ny = 2", "notes.txt": "one\n"}
    after = {"gone.py": None, "kept.py": "import os\nx = 1\n\n\ny = 2\nz = os.sep", "new.py": "n = 1\n"}
    page, truths = _example(tmp_path, before, after, "pass", [])
    assert truths["t"].after["gone.py"] == []
    assert page.count('<div class="file"') == 3


def test_a_file_that_does_not_parse_is_shown(tmp_path: Path) -> None:
    page, truths = _example(tmp_path, {}, {"m.py": "def f(:\n    return 1\n\n\nx = 1\n"}, "warn", [])
    assert truths["t"].report["parse_issues"]
    assert "Not fully analysed" in page


def test_build_refuses_a_case_that_does_not_do_what_it_claims(tmp_path: Path) -> None:
    code = "import time\n\n\nasync def f():\n    time.sleep(1)\n"
    with pytest.raises(ReportError, match="adg reported gate=fail"):
        _example(tmp_path, {}, {"m.py": code}, "pass", [])


# ------------------------------------------------------------------ inputs the page cannot show


def test_unknown_schema_version_is_refused() -> None:
    with pytest.raises(ReportError, match="schema_version"):
        load_report('{"schema_version": "2.0"}')


HEADER = "diff --git a/m.py b/m.py\n--- a/m.py\n+++ b/m.py\n"


def test_zero_length_hunk_positions() -> None:
    before = {"m.py": "a\nb\nc\n"}
    [inserted] = parse_diff(f"{HEADER}@@ -2,0 +3 @@\n+new\n", before)
    assert after_lines(inserted) == ["a", "b", "new", "c"]
    [deleted] = parse_diff(f"{HEADER}@@ -1,2 +0,0 @@\n-a\n-b\n", before)
    assert [(r.old, r.new) for r in deleted.rows] == [(1, None), (2, None), (3, 1)]


@pytest.mark.parametrize(
    ("diff", "message"),
    [
        (f"{HEADER}@@ -1 +1 @@\n-zzz\n+b\n", "does not apply"),
        (f"{HEADER}@@ -1,2 +1,2 @@\n a\n", "does not apply"),
        (f"{HEADER}@@ -9 +9 @@\n-a\n+b\n", "past the end"),
        (f"{HEADER}@@ -2 +5 @@\n-b\n+B\n", "does not follow"),
        (HEADER.replace("+++ b/m.py", "+++ b/other.py") + "@@ -1 +1 @@\n-a\n+b\n", "renames"),
        (HEADER.replace("m.py", "x.py") + "@@ -1 +1 @@\n-a\n+b\n", "not in before"),
        (f"{HEADER}@@ -1 +1 @@\r\n-a\n+b\n", "CR line endings"),
        ("diff --git a/i.png b/i.png\nBinary files a/i.png and b/i.png differ\n", "without text hunks"),
        (f"{HEADER}@@ -1 +1 @@\n-a\n+b\ndiff --git a/x b/x\nold mode 100644\nnew mode 100755\n", "without text hunks"),
    ],
)
def test_unsupported_diffs_are_refused(diff: str, message: str) -> None:
    with pytest.raises(ReportError, match=message):
        parse_diff(diff, {"m.py": "a\nb\nc\n"})
