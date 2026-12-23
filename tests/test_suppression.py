"""`# adg: ignore[RULE] reason="..."`: what it silences, and that it never does so out of sight."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import Repo, ScanChange, git, hits

from agent_diff_guard.cli import main

EXEC = "def f(db, t):\n    db.execute(f'select * from {t}')"


def test_a_reasoned_ignore_moves_the_finding_out_of_the_gate(scan_change: ScanChange) -> None:
    report = scan_change({"app.py": f'{EXEC}  # adg: ignore[ADG004] reason="t is an enum value"\n'})
    assert report.findings == [] and report.gate == "pass"
    [s] = report.suppressed
    assert (s.finding.rule_id.value, s.finding.location.start_line) == ("ADG004", 2)
    assert s.reason == "t is an enum value"


def test_without_a_reason_it_is_not_applied(scan_change: ScanChange) -> None:
    report = scan_change({"app.py": f"{EXEC}  # adg: ignore[ADG004]\n"})
    assert hits(report) == [("ADG004", 2)] and report.gate == "fail"
    assert "gives no `reason=" in report.findings[0].message


def test_only_the_named_rules_on_that_line_are_silenced(scan_change: ScanChange) -> None:
    code = (
        "import pickle\n"
        "# adg: ignore[ADG010, ADG004] reason='signed by us'\n"
        "# more context\n"
        "a = pickle.loads(x)\n"
        "b = pickle.loads(y)\n"
        "c = pickle.loads(z)  # adg: ignore[ADG001] reason='wrong rule'\n"
        "s = \"# adg: ignore[ADG010] reason='in a string'\"; d = pickle.loads(w)\n"
    )
    report = scan_change({"app.py": code})
    assert hits(report) == [("ADG010", 5), ("ADG010", 6), ("ADG010", 7)]
    assert [s.finding.location.start_line for s in report.suppressed] == [4]


def test_suppressed_findings_are_printed(repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"app.py": "x = 1\n"})
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"app.py": f'{EXEC}  # adg: ignore[ADG004] reason="t is an enum value"\n'})
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 0
    out = capsys.readouterr().out
    assert "app.py:2  ADG004 suppressed: t is an enum value" in out
    assert "suppressed: 1" in out


def test_a_reason_cannot_rewrite_the_terminal(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"app.py": "x = 1\n"})
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"app.py": f'{EXEC}  # adg: ignore[ADG004] reason="\x1b[2K\x1b[1Gdéjà \u202e vu"\n'})
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 0
    out = capsys.readouterr().out
    assert "app.py:2  ADG004 suppressed: \\x1b[2K\\x1b[1Gdéjà \\u202e vu\n" in out
    assert "\x1b" not in out and "\u202e" not in out


def test_carriage_returns_do_not_move_a_suppression_to_another_line(scan_change: ScanChange) -> None:
    code = "import pickle\n# a\r# b\npickle.loads(x)\ny = 1  # adg: ignore[ADG010] reason='about y'\n"
    report = scan_change({"app.py": code})
    assert hits(report) == [("ADG010", 4)] and report.suppressed == []
