"""End to end: the CLI on real diffs and a real git work tree, and the committed eval set."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import PYPROJECT, ROOT, Repo, git

from agent_diff_guard.cli import main
from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.evaluate import run

EVALS = ROOT / "evals"


def test_scan_base_against_work_tree(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"pyproject.toml": PYPROJECT, "app.py": "x = 1\n"})
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"app.py": "import pickle\n\ndef load(b):\n    return pickle.loads(b)\n"})
    code = main(["scan", "--base", "base", "--root", str(repo.root), "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert [(f["rule_id"], f["location"]["start_line"]) for f in report["findings"]] == [("ADG010", 4)]
    assert report["gate"] == "fail"


def test_scan_diff_file_exit_codes(repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"pyproject.toml": PYPROJECT})
    repo.commit()
    repo.write({"app.py": "def f(x):\n    try:\n        x()\n    except Exception:\n        pass\n"})
    patch = tmp_path / "pr.diff"
    patch.write_text(repo.diff(), encoding="utf-8")
    # ADG001 on `except Exception` is medium: below the default fail-on=high, so the gate warns
    assert main(["scan", "--diff", str(patch), "--root", str(repo.root)]) == 0
    assert "gate: WARN" in capsys.readouterr().out
    assert main(["scan", "--diff", str(patch), "--root", str(repo.root), "--fail-on", "medium"]) == 1
    sarif = tmp_path / "out.sarif"
    main(["scan", "--diff", str(patch), "--root", str(repo.root), "--format", "sarif", "--output", str(sarif)])
    assert json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"][0]["ruleId"] == "ADG001"


def test_bad_input_exits_2(tmp_path: Path) -> None:
    patch = tmp_path / "bad.diff"
    patch.write_text("--- a/f.py\n+++ b/f.py\n@@ -1,3 +1,3 @@\n x\n", encoding="utf-8")
    assert main(["scan", "--diff", str(patch), "--root", str(tmp_path)]) == 2
    assert main(["scan", "--base=--output=x", "--root", str(tmp_path)]) == 2


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"diff.mnemonicPrefix": "true"},
        {"diff.noprefix": "true"},
        {"diff.relative": "true"},
        {"diff.srcPrefix": "x/", "diff.dstPrefix": "y/"},
        {"color.ui": "always"},
    ],
    ids=lambda c: ",".join(c) or "default",
)
def test_the_users_git_config_does_not_hide_findings(
    repo: Repo, capsys: pytest.CaptureFixture[str], config: dict[str, str]
) -> None:
    repo.write({"b/app.py": "x = 1\n"})  # with noprefix, `b/app.py` must not become `app.py`
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"b/app.py": "try:\n    x()\nexcept:\n    pass\n"})
    for key, value in config.items():
        git(repo.root, "config", key, value)
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 1
    assert "b/app.py:3  ADG001 high" in capsys.readouterr().out


def test_a_subdirectory_as_root_scans_only_it_with_repository_paths(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.write({"pyproject.toml": PYPROJECT, "svc/app.py": "", "other.py": ""})
    repo.commit()
    git(repo.root, "branch", "base")
    swallow = "import requests\ntry:\n    requests.x()\nexcept:\n    pass\n"
    repo.write({"svc/app.py": swallow, "other.py": swallow})
    assert main(["scan", "--base", "base", "--root", str(repo.root / "svc")]) == 1
    out = capsys.readouterr().out
    assert "svc/app.py:4  ADG001" in out and "other.py" not in out
    assert "findings: 1, files scanned: 1" in out  # `requests` is found in the root pyproject.toml


def test_git_errors_reach_the_user(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"a.py": ""})
    repo.commit()
    assert main(["scan", "--base", "no-such-branch", "--root", str(repo.root)]) == 2
    assert "no-such-branch" in capsys.readouterr().err


def test_a_partly_analysed_file_is_not_called_unanalysed(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.write({"README.md": ""})
    repo.commit()
    repo.write({"app.py": "x = = 1\ntry:\n    x()\nexcept:\n    pass\n"})
    patch = tmp_path / "pr.diff"
    patch.write_text(repo.diff(), encoding="utf-8")
    assert main(["scan", "--diff", str(patch), "--root", str(repo.root)]) == 1
    assert "app.py: partly analysed (syntax error" in capsys.readouterr().out


SWALLOW = "try:\n    x()\nexcept:\n    pass\n"  # ADG001, high, on the third line


def scan_base(repo: Repo, before: dict[str, str | bytes], after: dict[str, str | bytes], *args: str) -> int:
    repo.write(before)
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write(after)
    git(repo.root, "add", "-A")
    return main(["scan", "--base", "base", "--root", str(repo.root), *args])


def test_a_changed_file_that_cannot_be_analysed_fails_the_gate(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    """Otherwise one unreadable expression would let everything else in the file through."""
    deep = "x = " + " + ".join(["a"] * 50_000) + "\n"
    assert scan_base(repo, {"a.py": ""}, {"a.py": "y = 1\n", "deep.py": SWALLOW + deep}) == 1
    out = capsys.readouterr().out
    assert "deep.py: not analysed" in out
    assert "gate: FAIL (fail-on: high; 1 changed Python file(s) not analysed)" in out


def test_removing_what_could_not_be_analysed_passes(repo: Repo) -> None:
    deep = "x = " + " + ".join(["a"] * 50_000) + "\n"
    assert scan_base(repo, {"a.py": deep}, {"a.py": "x = 1\n"}) == 0


def test_a_wrong_root_does_not_pass(repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"app.py": SWALLOW})
    patch = tmp_path / "pr.diff"
    patch.write_text(repo.diff(), encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert main(["scan", "--diff", str(patch), "--root", str(elsewhere)]) == 1
    out = capsys.readouterr().out
    assert "app.py: not analysed (post-image not found)" in out and "files scanned: 0, gate: FAIL" in out


@pytest.mark.parametrize("attribute", ["*.py -diff", "app.py binary", "*.py -text -diff"])
def test_gitattributes_in_the_change_do_not_hide_a_file(
    repo: Repo, capsys: pytest.CaptureFixture[str], attribute: str
) -> None:
    assert scan_base(repo, {"app.py": "x = 1\n"}, {"app.py": SWALLOW, ".gitattributes": attribute + "\n"}) == 1
    assert "app.py:3  ADG001 high" in capsys.readouterr().out


@pytest.mark.parametrize("encoding", ["CP037", "UTF-16LE"])
def test_an_encoding_attribute_does_not_hide_a_file(
    repo: Repo, capsys: pytest.CaptureFixture[str], encoding: str
) -> None:
    """git decodes the file with it before the diff, so the diff has other lines than the file."""
    attributes = f"*.py working-tree-encoding={encoding}\n"
    code = SWALLOW if len(SWALLOW) % 2 == 0 else SWALLOW + "\n"  # UTF-16 needs an even number of bytes
    assert scan_base(repo, {"a.txt": ""}, {"app.py": code, ".gitattributes": attributes}) == 1
    assert "app.py: not analysed (the file is not the version in the diff" in capsys.readouterr().out


def test_a_file_changed_after_the_diff_was_taken_does_not_pass(repo: Repo) -> None:
    repo.write({"app.py": SWALLOW})
    report = scan(repo.diff(), MemorySource({"app.py": "# one more line\n" + SWALLOW}))
    assert report.findings == [] and report.files_scanned == [] and report.gate == "fail"


def test_line_endings_and_a_byte_order_mark_are_not_another_version(repo: Repo) -> None:
    attributes = "*.py text eol=crlf\n"
    code = b"\xef\xbb\xbf" + SWALLOW.replace("\n", "\r\n").encode() + b"# caf\xe9"  # not UTF-8, no final newline
    assert scan_base(repo, {"a.py": "", ".gitattributes": attributes}, {"app.py": code}, "--fail-on", "critical") == 0


@pytest.mark.parametrize(
    ("target", "gate"), [("../lib/real.py", "pass"), ("notes.txt", "fail"), ("exec(x)#.py", "fail")]
)
@pytest.mark.parametrize("before", [None, "old.py"], ids=["new", "changed"])
def test_a_symbolic_link_is_checked_under_the_name_of_its_target(target: str, gate: str, before: str | None) -> None:
    head = (
        "new file mode 120000\nindex 0000000..1\n--- /dev/null" if before is None else "index 1..2 120000\n--- a/l.py"
    )
    old = f"-{before}\n\\ No newline at end of file\n" if before else ""
    hunk = f"@@ -{'1' if before else '0,0'} +1 @@\n{old}+{target}\n\\ No newline at end of file\n"
    report = scan(f"diff --git a/l.py b/l.py\n{head}\n+++ b/l.py\n{hunk}", MemorySource({"l.py": SWALLOW}))
    assert (report.gate, report.findings) == (gate, [])


def test_the_users_attributes_file_and_size_limit_do_not_hide_a_file(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    attributes = tmp_path / "attributes"
    attributes.write_text("*.py -diff\n", encoding="utf-8")
    git(repo.root, "config", "core.attributesFile", attributes.as_posix())
    git(repo.root, "config", "core.bigFileThreshold", "1")
    assert scan_base(repo, {"app.py": "x = 1\n"}, {"app.py": SWALLOW}) == 1
    assert "app.py:3  ADG001 high" in capsys.readouterr().out


def test_a_python_file_without_text_in_the_diff_is_not_skipped_silently() -> None:
    diff = (
        "diff --git a/app.py b/app.py\nindex 1..2 100644\nBinary files a/app.py and b/app.py differ\n"
        "diff --git a/logo.png b/logo.png\nindex 1..2 100644\nBinary files a/logo.png and b/logo.png differ\n"
        "diff --git a/old.py b/old.py\ndeleted file mode 100644\nBinary files a/old.py and /dev/null differ\n"
    )
    report = scan(diff, MemorySource({"app.py": SWALLOW, "logo.png": ""}))
    assert [(p.path, "git diff --text" in p.message) for p in report.parse_issues] == [("app.py", True)]
    assert report.gate == "fail"


def test_a_null_byte_does_not_hide_a_file(repo: Repo) -> None:
    assert scan_base(repo, {"a.py": ""}, {"app.py": SWALLOW.encode() + b"# \0\n"}) == 1


def test_text_renamed_to_python_is_checked(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"notes.txt": SWALLOW})
    repo.commit()
    git(repo.root, "branch", "base")
    git(repo.root, "mv", "notes.txt", "app.py")
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 1
    assert "app.py:3  ADG001 high" in capsys.readouterr().out


@pytest.mark.parametrize("before", [None, "".join(f"y{i} = {i}\n" for i in range(30))], ids=["new", "modified"])
@pytest.mark.parametrize(
    "header", ["# note" + "\r" * 40 + "\n", '"""doc' + "\r\\n" * 40 + '"""\r\n'], ids=["comment", "docstring"]
)
def test_carriage_returns_do_not_move_findings_off_the_added_lines(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str], header: str, before: str | None
) -> None:
    """`ast` counts a lone carriage return as a line, git does not."""
    base: dict[str, str | bytes] = {"a.py": ""} if before is None else {"app.py": before}
    assert scan_base(repo, base, {"app.py": header + (before or "") + SWALLOW}) == 1
    assert "ADG001 high" in capsys.readouterr().out
    patch = tmp_path / "pr.diff"
    raw = ["git", "-c", "core.autocrlf=false", "-C", str(repo.root), "diff", "--cached", "base"]
    patch.write_bytes(subprocess.run(raw, check=True, capture_output=True).stdout)
    assert main(["scan", "--diff", str(patch), "--root", str(repo.root)]) == 1


def test_carriage_returns_do_not_report_lines_the_diff_did_not_touch(repo: Repo) -> None:
    old = "# a\r\r\r\n" + SWALLOW
    assert scan_base(repo, {"app.py": old}, {"app.py": old + "x = 1\ny = 2\nz = 3\n"}) == 0


def test_a_malformed_diff_is_not_quoted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    token = "ghp" + "_a8Kz3Lq9Xw7Pm2Rt5Yc1Vn6Hb4Jd0Fg8Ts2Q"
    patch = tmp_path / "bad.diff"
    patch.write_text(f"--- a/f.py\n+++ b/f.py\n@@ -1 +1,3 @@\n x\n{token}\n+y\n", encoding="utf-8")
    assert main(["scan", "--diff", str(patch), "--root", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "diff line 5: unexpected line inside hunk" in err and token[:8] not in err


@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_a_path_that_stdout_cannot_encode_is_escaped(repo: Repo, output_format: str) -> None:
    repo.write({"pyproject.toml": PYPROJECT})
    repo.commit()
    git(repo.root, "branch", "base")
    repo.write({"\u049b\u0430\u043b\u0430.py": "import pickle\npickle.loads(b)\n"})
    git(repo.root, "add", "-A")
    done = subprocess.run(
        [sys.executable, "-m", "agent_diff_guard.cli", "scan", "--base", "base", "--format", output_format],
        cwd=repo.root,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},  # what Windows gives a pipe or a file
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == 1 and done.stderr == b""
    out = done.stdout.decode("cp1252")
    assert "ADG010" in out and "\\u049b\\u0430\\u043b\\u0430.py" in out
    if output_format == "json":
        assert json.loads(out)["findings"][0]["location"]["path"] == "\u049b\u0430\u043b\u0430.py"


def test_an_empty_scan_says_that_nothing_was_checked(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write({"pyproject.toml": PYPROJECT, "app.py": "x = 1\n"})
    repo.commit()
    git(repo.root, "branch", "base")
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 0
    empty = capsys.readouterr().out.splitlines()
    assert empty[0].startswith("Nothing was checked: the diff changes no Python file.")
    assert empty[1:] == ["findings: 0, files scanned: 0, gate: PASS (fail-on: high)"]
    repo.write({"app.py": "x = 2\n"})
    assert main(["scan", "--base", "base", "--root", str(repo.root)]) == 0
    assert capsys.readouterr().out == "findings: 0, files scanned: 1, gate: PASS (fail-on: high)\n"


def test_eval_without_the_dataset_says_where_it_is(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["eval", str(tmp_path / "dataset.json")]) == 2
    err = capsys.readouterr().err
    assert "dataset.json was not found" in err and "clone the repository" in err


def test_eval_set_scores_and_no_false_positive_on_clean_cases() -> None:
    result = run(EVALS / "dataset.json")
    assert [c.case_id for c in result.clean_cases() if c.false_positives] == []
    assert all(c.parse_issues_ok for c in result.cases)
    # Regression guard on the current numbers; update deliberately when rules change.
    # The one FP is ADG008 on c24's `subprocess.run` without a timeout, which the case does not label.
    assert (sum(result.tp.values()), sum(result.fp.values()), sum(result.fn.values())) == (46, 1, 0)


def test_dataset_is_up_to_date_with_its_builder() -> None:
    proc = subprocess.run([sys.executable, str(EVALS / "build_dataset.py"), "--check"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_every_eval_diff_applies_to_its_fixture(tmp_path: Path) -> None:
    data = json.loads((EVALS / "dataset.json").read_text(encoding="utf-8"))
    for case in data["cases"]:
        work = tmp_path / case["id"]
        shutil.copytree(EVALS / case["fixture_dir"], work)
        git(work, "apply", str(EVALS / case["diff_path"]))
        post = {p.relative_to(work).as_posix(): p.read_bytes().decode() for p in work.rglob("*") if p.is_file()}
        assert post == case["files"], case["id"]


def test_corpus_labels_belong_to_pinned_packages() -> None:
    packages = json.loads((EVALS / "corpus" / "packages.json").read_text(encoding="utf-8"))
    labels = json.loads((EVALS / "corpus" / "labels.json").read_text(encoding="utf-8"))["findings"]
    for name, findings in labels.items():
        pinned = {f"{p['name']}-{p['version']}" for p in packages[name]}
        assert {f["package"] for f in findings} <= pinned
        assert all(f["correct"] or f.get("note") for f in findings), "a wrong finding needs a reason"
        assert not any(f["worth_changing"] and not f["correct"] for f in findings)
