"""The composite action's scan script, run against real git repositories, and the README snippet."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import GIT_ENV, ROOT, Repo, git

SCRIPT = ROOT / "scripts" / "action-scan.sh"
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the action runs the script with bash")


def run_script(cwd: Path, tmp: Path, **env: str) -> tuple[int, dict[str, str], str]:
    output = tmp / "github_output"
    output.write_text("", encoding="utf-8")
    full_env = {
        **GIT_ENV,
        "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_OUTPUT": str(output),
        "RUNNER_TEMP": str(tmp),
        **env,
    }
    proc = subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=cwd,
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    return proc.returncode, outputs, proc.stdout + proc.stderr


@pytest.fixture
def pr_repo(tmp_path: Path) -> tuple[Repo, str]:
    repo = Repo(tmp_path / "repo")
    repo.write({"pyproject.toml": '[project]\nname = "demo"\nversion = "0"\n', "app.py": "x = 1\n"})
    repo.commit()
    base = git(repo.root, "rev-parse", "HEAD").strip()
    return repo, base


def test_finding_writes_sarif_and_reports_gate_failure(pr_repo: tuple[Repo, str], tmp_path: Path) -> None:
    repo, base = pr_repo
    repo.write({"app.py": "import pickle\n\nx = pickle.loads(b'')\n"})
    repo.commit()
    code, outputs, log = run_script(repo.root, tmp_path, ADG_BASE=base)
    assert code == 0, log  # the gate is applied by a later step, after the upload
    assert outputs["exit-code"] == "1"
    sarif = json.loads(Path(outputs["sarif-file"]).read_text(encoding="utf-8"))
    assert [r["ruleId"] for r in sarif["runs"][0]["results"]] == ["ADG010"]
    assert outputs["sarif-file"] == str(tmp_path / "agent-diff-guard.sarif")
    assert "app.py:3  ADG010" in log


def test_clean_change_passes(pr_repo: tuple[Repo, str], tmp_path: Path) -> None:
    repo, base = pr_repo
    repo.write({"app.py": "x = 2\n"})
    repo.commit()
    code, outputs, _ = run_script(repo.root, tmp_path, ADG_BASE=base, ADG_SARIF=str(tmp_path / "out.sarif"))
    assert (code, outputs["exit-code"]) == (0, "0")
    assert json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))["runs"][0]["results"] == []


def test_fail_on_is_passed_through(pr_repo: tuple[Repo, str], tmp_path: Path) -> None:
    repo, base = pr_repo
    repo.write({"app.py": "def f(x):\n    try:\n        x()\n    except Exception:\n        pass\n"})
    repo.commit()
    # ADG001 on `except Exception` is medium: below the default gate, at or above `medium`
    assert run_script(repo.root, tmp_path, ADG_BASE=base)[1]["exit-code"] == "0"
    assert run_script(repo.root, tmp_path, ADG_BASE=base, ADG_FAIL_ON="medium")[1]["exit-code"] == "1"


DEEP = "[" * 3000 + "]" * 3000


@pytest.mark.parametrize(
    "extra",
    [
        {".gitattributes": "*.py -diff\n"},
        {"pyproject.toml": f"[tool.x]\na = {DEEP}\n"},
        {"app.py": "x = " + " + ".join(["a"] * 50_000) + "\n"},
    ],
    ids=["gitattributes", "manifest", "file that cannot be analysed"],
)
def test_a_change_cannot_switch_the_gate_off(pr_repo: tuple[Repo, str], tmp_path: Path, extra: dict[str, str]) -> None:
    repo, base = pr_repo
    repo.write({"app.py": "import pickle\n\nx = pickle.loads(b'')\n", **extra})
    repo.commit()
    code, outputs, log = run_script(repo.root, tmp_path, ADG_BASE=base)
    assert (code, outputs["exit-code"]) == (0, "1"), log


@pytest.mark.parametrize("base", ["", "--output=/tmp/x", "does-not-exist"])
def test_bad_base_stops_with_exit_2(pr_repo: tuple[Repo, str], tmp_path: Path, base: str) -> None:
    repo, _ = pr_repo
    code, outputs, log = run_script(repo.root, tmp_path, ADG_BASE=base)
    assert code == 2
    assert outputs == {}
    assert "::error::agent-diff-guard" in log


def test_shallow_clone_asks_for_full_history(pr_repo: tuple[Repo, str], tmp_path: Path) -> None:
    repo, base = pr_repo
    repo.write({"app.py": "x = 3\n"})
    repo.commit()
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "--quiet", "--depth", "1", f"file://{repo.root}", str(shallow))
    git(shallow, "fetch", "--quiet", "--depth", "1", "origin", base)  # base present, history not
    code, _, log = run_script(shallow, tmp_path, ADG_BASE=base)
    assert code == 2
    assert "fetch-depth: 0" in log


def test_action_files_and_readme_snippet() -> None:
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in action
    assert 'bash "$GITHUB_ACTION_PATH/scripts/action-scan.sh"' in action
    # inputs reach the script through env, never through ${{ }} inside a run block
    for block in re.findall(r"run: \|\n((?:        .*\n)+)", action):
        assert "${{" not in block
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "uses: foxfordkz-cyber/agent-diff-guard@main" in readme
    dogfood = (ROOT / ".github" / "workflows" / "adg.yml").read_text(encoding="utf-8")
    assert "uses: ./" in dogfood
