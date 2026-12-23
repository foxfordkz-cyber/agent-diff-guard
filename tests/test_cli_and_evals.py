"""End to end: the CLI on real diffs and a real git work tree, and the committed eval set."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import PYPROJECT, ROOT, Repo, git

from agent_diff_guard.cli import main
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
