"""tree-sitter-guided recovery: files `ast` rejects are partly checked, files it accepts are not
touched at all."""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path
from textwrap import dedent

import pytest
from conftest import ROOT, ScanChange

from agent_diff_guard import recovery
from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.models import AuditReport

DATASET = ROOT / "evals" / "dataset.json"

# A module with one finding per pass-1 rule (`timeout=` keeps ADG008 out). Its findings are the
# reference: appending a broken function must not change them, except for the confidence penalty.
VALID = dedent("""
    import pickle
    import requests

    API_TOKEN = "q8Zr2mXv7LkP4tWs9bNc"


    async def fetch(url):
        return requests.get(url, timeout=10)


    def load(blob):
        return pickle.loads(blob)


    def lookup(cur, name):
        cur.execute(f"select * from users where name = '{name}'")


    def quiet(fn):
        try:
            fn()
        except Exception:
            pass
""").lstrip()

BROKEN_TAILS = {
    "unclosed-paren": "\n\ndef handler(event:\n    return event['body']\n",
    "missing-colon": "\n\ndef handler(event)\n    return event['body']\n",
    "half-assignment": "\n\ndef total(xs):\n    t =\n    return t\n",
    "stray-token": "\n\ndef f(x):\n    return x +* 2\n",
    "py314-except": "\n\ndef g(fn):\n    try:\n        fn()\n    except ValueError, TypeError:\n        return None\n",
}

needs_ts = pytest.mark.skipif(not recovery.available(), reason="tree-sitter-python not installed")


def _python_sources() -> Iterator[tuple[str, str]]:
    data = json.loads(DATASET.read_text(encoding="utf-8"))
    for case in data["cases"]:
        for path, text in case["files"].items():
            if path.endswith(".py"):
                yield f"{case['id']}:{path}", text
    for path in sorted((*ROOT.glob("src/**/*.py"), *ROOT.glob("tests/*.py"))):
        yield path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")


def _signature(report: AuditReport) -> list[tuple[str, int, str, str]]:
    return [(f.rule_id.value, f.location.start_line, f.severity.value, f.message) for f in report.findings]


def _new_file(path: str, text: str) -> AuditReport:
    """Scan `text` as a file the diff adds in full."""
    lines = text.splitlines()
    diff = (
        f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n" + "".join(f"+{line}\n" for line in lines)
    )
    files = {"pyproject.toml": '[project]\nname = "demo"\nversion = "0"\ndependencies = ["requests"]\n', path: text}
    return scan(diff, MemorySource(files))


def test_a_file_ast_parses_is_returned_untouched() -> None:
    count = 0
    for name, text in _python_sources():
        tree, recovered = recovery.parse(text)
        if recovered is None:
            count += 1
            assert ast.dump(tree, include_attributes=True) == ast.dump(ast.parse(text), include_attributes=True), name
    assert count > 50  # the eval post-images and this repository's own sources


def test_eval_results_identical_with_and_without_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(DATASET.read_text(encoding="utf-8"))
    with_recovery = [scan(c["diff"], MemorySource(c["files"])).model_dump() for c in data["cases"]]
    table = render_table(run(DATASET))
    monkeypatch.setattr(recovery, "_parser", lambda: None)
    without = [scan(c["diff"], MemorySource(c["files"])).model_dump() for c in data["cases"]]
    parseable = [
        (a, b)
        for a, b in zip(with_recovery, without, strict=True)
        if not any(i["message"].startswith("syntax error") for i in b["parse_issues"])
    ]
    assert len(parseable) == len(data["cases"]) - 1  # c20 holds the one file that does not parse
    assert all(a == b for a, b in parseable)
    assert table == render_table(run(DATASET))


@needs_ts
@pytest.mark.parametrize("kind", sorted(BROKEN_TAILS))
def test_findings_outside_the_broken_lines_are_kept(kind: str) -> None:
    reference = _new_file("app.py", VALID)
    assert sorted(f.rule_id.value for f in reference.findings) == [
        "ADG001",
        "ADG002",
        "ADG004",
        "ADG006",
        "ADG010",
    ]
    broken = _new_file("app.py", VALID + BROKEN_TAILS[kind])
    assert _signature(broken) == _signature(reference)
    for got, ref in zip(broken.findings, reference.findings, strict=True):
        assert got.confidence == pytest.approx(max(0.0, ref.confidence - 0.15))
    (issue,) = broken.parse_issues
    assert issue.message.startswith("syntax error:")
    assert "the rest of the file was checked" in issue.message
    assert broken.files_scanned == ["app.py"]


@needs_ts
def test_broken_async_header_keeps_the_coroutine_context(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "svc.py": dedent("""
                import requests

                async def fetch(url)
                    return requests.get(url, timeout=10)
            """).lstrip()
        }
    )
    assert [(f.rule_id.value, f.location.start_line) for f in report.findings] == [("ADG002", 4)]
    assert report.parse_issues[0].line == 3


@needs_ts
def test_a_node_that_holds_a_replaced_line_is_not_reported() -> None:
    text = dedent("""
        import logging

        def run(fn):
            try:
                fn()
            except Exception:
                logging.exception("failed: %s", fn
    """).lstrip()
    report = _new_file("job.py", text)
    # the logging line is replaced, which would make the handler look silent: no ADG001
    assert report.findings == []
    assert "line 7" in report.parse_issues[0].message


@needs_ts
def test_syntax_newer_than_the_interpreter_skips_only_that_statement() -> None:
    text = 'import pickle\n\ntype Alias = list[\n    int,\n]\n\ndata = pickle.loads(b"")\n'
    report = _new_file("new.py", text)
    assert [(f.rule_id.value, f.location.start_line) for f in report.findings] == [("ADG010", 7)]
    try:
        ast.parse(text)
    except SyntaxError:  # Python 3.11: tree-sitter supplies the statement's three lines
        assert "lines 3-5" in report.parse_issues[0].message
    else:
        assert report.parse_issues == []


@needs_ts
def test_crlf_line_numbers_survive_recovery() -> None:
    text = (VALID + BROKEN_TAILS["missing-colon"]).replace("\n", "\r\n")
    assert _signature(_new_file("app.py", text)) == _signature(_new_file("app.py", VALID))


def test_without_tree_sitter_a_broken_file_is_a_parse_issue(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recovery, "_parser", lambda: None)
    report = _new_file("app.py", VALID + BROKEN_TAILS["unclosed-paren"])
    assert report.findings == []
    assert report.files_scanned == []
    assert report.parse_issues[0].message == "syntax error: '(' was never closed"


@needs_ts
def test_an_unterminated_triple_quote_ends_the_checked_part() -> None:
    text = 'import pickle\n\nfirst = pickle.loads(b"")\nx = """never closed\n\npickle.loads(b"")\n'
    report = _new_file("app.py", text)
    # after the opening quotes the rest may be string content, so only line 3 is checked
    assert [(f.rule_id.value, f.location.start_line) for f in report.findings] == [("ADG010", 3)]
    assert "lines 4-6" in report.parse_issues[0].message


@needs_ts
def test_unrecoverable_file_is_a_parse_issue() -> None:
    # recovery replaces line 2 with `pass` under the decorator, which still does not parse
    report = _new_file("app.py", 'import pickle\n@decorator\nx = = 1\npickle.loads(b"")\n')
    assert report.findings == []
    assert report.files_scanned == []
    assert report.parse_issues[0].message.startswith("syntax error:")


def test_recovery_never_writes_the_file(tmp_path: Path) -> None:
    target = tmp_path / "app.py"
    target.write_text(VALID + BROKEN_TAILS["stray-token"], encoding="utf-8")
    before = target.read_bytes()
    recovery.parse(target.read_text(encoding="utf-8"))
    assert target.read_bytes() == before
