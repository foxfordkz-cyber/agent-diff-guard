"""`adg scan --explain`: what it shows, in which order, and that it changes nothing else."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from conftest import PYPROJECT, Repo, git

from agent_diff_guard.cli import main
from agent_diff_guard.models import RuleId
from agent_diff_guard.rules import RULES

QUALITY_RULES = {"ADG001", "ADG002", "ADG003", "ADG007", "ADG008", "ADG009", "ADG011"}

# One change with every kind of file the report has to get right: an edit inside a multi-line call
# in a renamed file (spaces, then Cyrillic), a deletion, a new file with spaces and an accent, a
# file with a syntax error, and a file that is not Python.
PRE = {
    "pyproject.toml": PYPROJECT,
    "gone.py": "def f(xs=[]):\n    xs.append(1)\n",
    "my jobs/old name.py": "import subprocess\n\n\nasync def build(target):\n    return subprocess.run(\n"
    '        ["make", target],\n        check=False,\n        timeout=10,\n    )\n\n\n'
    "def untouched(x=[]):\n    x.append(1)\n    return x\n",
}
POST = {
    "my jobs/новое имя.py": PRE["my jobs/old name.py"].replace("check=False", "check=True"),
    "zz été.py": "def f(x):\n    try:\n        x()\n    except Exception:\n        pass\n\n\n"
    'def g(name, seen=[]):\n    seen.append(name + "é")\n    return seen\n',
    "broken.py": "import time\n\n\ndef half(:\n    pass\n\n\nasync def f():\n    time.sleep(1)\n",
    "notes.txt": "naïve\n",
}


@pytest.fixture
def change(repo: Repo) -> Repo:
    repo.write(PRE)
    repo.commit()
    git(repo.root, "branch", "base")
    (repo.root / "gone.py").unlink()
    (repo.root / "my jobs/old name.py").unlink()
    repo.write(POST)
    git(repo.root, "add", "-A")
    return repo


def explain(repo: Repo, capsys: pytest.CaptureFixture[str], *extra: str) -> tuple[int, str]:
    code = main(["scan", "--base", "base", "--root", str(repo.root), "--explain", *extra])
    return code, capsys.readouterr().out


def test_multi_file_change(change: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = explain(change, capsys)
    findings, rules = out.split("== Rules (3) ==")
    # Failing findings by path and line, then the rest, then the file with a syntax error.
    heads = re.findall(r"^(?:== .+ ==|\S.*?:\d+  \S+ \S+)", findings, flags=re.MULTILINE)
    assert heads == [
        "== Fails the gate (3) ==",
        "broken.py:9  ADG002 high",
        "my jobs/новое имя.py:5  ADG002 high",
        "zz été.py:8  ADG009 high",
        "== Below the gate (1) ==",
        "zz été.py:4  ADG001 medium",
        "== Not fully checked (1) ==",
        "broken.py:4  syntax error:",
    ]
    # The renamed file: the call starts on an unchanged line, the edit is two lines further down.
    assert (
        "    changed: line 7\n      5 |     return subprocess.run(\n        | ...\n    + 7 |         check=True," in out
    )
    assert "    changed: lines 4-5\n    + 4 |     except Exception:\n    + 5 |         pass\n" in out
    assert "gone.py" not in out  # deleted
    assert "untouched" not in out  # an old problem in a file the diff renames
    assert re.findall(r"^(ADG\d+) ", rules, flags=re.MULTILINE) == ["ADG001", "ADG002", "ADG009"]  # each once
    assert code == 1
    assert out.endswith("findings: 4, files scanned: 3, gate: FAIL (fail-on: high)\n")


def test_every_finding_line_and_the_summary_match_the_short_report(
    change: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    _, explained = explain(change, capsys)
    main(["scan", "--base", "base", "--root", str(change.root)])
    short = capsys.readouterr().out.splitlines()
    for line in short:
        if "not analysed" not in line:
            assert line in explained.splitlines()


@pytest.mark.parametrize(("fail_on", "failing", "passing"), [("high", 3, 1), ("medium", 4, 0), ("critical", 0, 4)])
def test_groups_follow_fail_on_and_exit_code_is_unchanged(
    change: Repo, capsys: pytest.CaptureFixture[str], fail_on: str, failing: int, passing: int
) -> None:
    code, out = explain(change, capsys, "--fail-on", fail_on)
    assert (f"== Fails the gate ({failing}) ==" in out) == bool(failing)
    assert (f"== Below the gate ({passing}) ==" in out) == bool(passing)
    assert code == main(["scan", "--base", "base", "--root", str(change.root), "--fail-on", fail_on]) == bool(failing)


def test_output_file_and_format_check(change: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, out = explain(change, capsys)
    target = tmp_path / "report.txt"
    assert explain(change, capsys, "--output", str(target)) == (1, "")
    assert target.read_text(encoding="utf-8") == out
    for output_format in ("json", "sarif"):
        with pytest.raises(SystemExit) as stop:
            explain(change, capsys, "--format", output_format)
        assert stop.value.code == 2


def test_clean_change_prints_only_the_summary(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write(PRE)
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"ok.py": "x = 1\n"})
    git(repo.root, "add", "-A")
    assert explain(repo, capsys) == (0, "findings: 0, files scanned: 1, gate: PASS (fail-on: high)\n")


def scan_new_file(repo: Repo, capsys: pytest.CaptureFixture[str], name: str, text: str) -> str:
    repo.write({"pyproject.toml": PYPROJECT})
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({name: text})
    git(repo.root, "add", "-A")
    return explain(repo, capsys)[1]


def test_long_code_is_cut(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    call = "import requests\n\nrequests.post(\n" + "".join(f"    field_{i}={i},\n" for i in range(30)) + ")\n"
    out = scan_new_file(repo, capsys, "m.py", call + "requests.get('" + "x" * 500 + "')\n")
    assert "    changed: lines 3-34\n    +  3 | requests.post(\n    +  4 |     field_0=0,\n" in out
    assert "    + 10 |     field_6=6,\n         | ... 24 more\n" in out
    assert "x" * 100 + "..." in out
    assert max(map(len, out.splitlines())) < 250


def test_control_and_invisible_characters_are_escaped(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    text = "import requests\n\nrequests.get('caf\u00e9 \u200b\u202e', headers={'\x1b[2J': ''})\n"
    out = scan_new_file(repo, capsys, "m.py", text)
    assert "    + 3 | requests.get('café \\u200b\\u202e', headers={'\\x1b[2J': ''})\n" in out


def test_a_value_the_report_redacts_is_not_shown_by_another_finding(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    value = "q9Zt7LmW2xRb8KcV"  # synthetic
    text = f"import requests\n\nrequests.get(\n    'https://api.test',\n    token='{value}',\n)\n"
    out = scan_new_file(repo, capsys, "m.py", text)
    assert {"ADG006", "ADG008"} <= set(re.findall(r"ADG\d+", out))
    assert value not in out
    assert "    + 5 | <hidden: ADG006 reports a value on this line>\n    + 6 | )\n" in out


def test_missing_file_gets_a_hint(repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    patch = tmp_path / "pr.diff"
    patch.write_text("--- /dev/null\n+++ b/app.py\n@@ -0,0 +1 @@\n+x = 1\n", encoding="utf-8")
    assert main(["scan", "--diff", str(patch), "--root", str(tmp_path), "--explain"]) == 0
    assert capsys.readouterr().out == (
        "== Not fully checked (1) ==\n\n"
        "app.py  post-image not found\n"
        "    The diff names this file, but it is not under --root: point --root at the changed files.\n\n"
        "findings: 0, files scanned: 0, gate: WARN (fail-on: high)\n"
    )


def test_json_does_not_carry_the_guidance(change: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    main(["scan", "--base", "base", "--root", str(change.root), "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert set(report["findings"][0]) == {
        "rule_id",
        "rule_name",
        "severity",
        "confidence",
        "message",
        "location",
        "fingerprint",
    }


def test_quality_rules_have_guidance_and_the_others_link_to_their_page() -> None:
    for rule in RuleId:
        meta = RULES[rule]
        assert bool(meta.why) == bool(meta.fix) == (rule.value in QUALITY_RULES), rule
