"""The same change gives the same report: any directory, any git config, any stdout encoding."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import GIT_ENV, PYPROJECT, Repo, git

from agent_diff_guard.cli import main
from agent_diff_guard.engine import MemorySource, scan

BLOCKING = "import time\n\n\nasync def tick():\n    time.sleep(1)\n"
# Which half of this swap git shows as added depends on the diff algorithm: with patience only `a`
# is new, with the default `c` is too, and it has a finding.
OLD_ORDER = "def c(z=[]):\n    z.append(1)\n    return z\n\n\nB = 2\n\n\n"
NEW_ORDER = "def a(x=[]):\n    x.append(1)\n    return x\n\n\nB = 2\n\n\n" + OLD_ORDER.removesuffix("B = 2\n\n\n")

# Likewise for a repeated block: without the indent heuristic git shows the second copy as added.
GUARDED = "    try:\n        {}()\n    except Exception:\n        pass\n"
OLD_CALLS = "def m():\n" + GUARDED.format("a") + GUARDED.format("b")
NEW_CALLS = "def m():\n" + GUARDED.format("a") + GUARDED.format("a") + GUARDED.format("b")


@pytest.fixture
def work(tmp_path: Path) -> Repo:
    """A work tree whose directories `b` and `w` look like git's path prefixes."""
    repo = Repo(tmp_path / "work tree")
    repo.write({"pyproject.toml": PYPROJECT, "b/mod.py": "x = 1\n", "b/old.py": BLOCKING})
    repo.write({"order.py": OLD_ORDER, "calls.py": OLD_CALLS})
    repo.commit()
    git(repo.root, "branch", "base")
    (repo.root / "b/old.py").rename(repo.root / "b/имя файла.py")
    repo.write(
        {
            "b/mod.py": BLOCKING,
            "b/имя файла.py": BLOCKING.replace("sleep(1)", "sleep(2)"),
            "w/new file.py": "from time import sleep\n\n\nasync def wait(n):\n    sleep(n)\n",
            "order.py": NEW_ORDER,
            "calls.py": NEW_CALLS,
        }
    )
    git(repo.root, "add", "-A")
    (tmp_path / "order").write_text("w/*\norder.py\nb/*\n", encoding="utf-8")
    return repo


def adg(cwd: Path, *args: str, **env: str) -> tuple[int, bytes]:
    proc = subprocess.run(
        [sys.executable, "-m", "agent_diff_guard.cli", "scan", *args],
        cwd=cwd,
        env={**GIT_ENV, "PYTHONIOENCODING": "utf-8", **env},
        capture_output=True,
        timeout=60,
    )
    assert b"Traceback" not in proc.stderr, proc.stderr.decode()
    return proc.returncode, proc.stdout


def config(key: str, value: str) -> dict[str, str]:
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": key, "GIT_CONFIG_VALUE_0": value}


def paths(stdout: bytes) -> list[str]:
    report = json.loads(stdout)
    assert report["parse_issues"] == []
    return [f["location"]["path"] for f in report["findings"] if f["rule_id"] == "ADG002"]


ALL = ["b/mod.py", "b/имя файла.py", "w/new file.py"]


def test_report_does_not_depend_on_the_directory(work: Repo) -> None:
    code, top = adg(work.root, "--base", "base", "--format", "json")
    assert (code, paths(top)) == (1, ALL)
    assert adg(work.root / "b", "--base", "base", "--format", "json") == (code, top)
    assert adg(work.root.parent, "--base", "base", "--root", str(work.root / "w"), "--format", "json") == (code, top)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("diff.noprefix", "true"),
        ("diff.mnemonicPrefix", "true"),
        ("diff.relative", "true"),
        ("diff.renames", "false"),
        ("diff.algorithm", "patience"),
        ("diff.indentHeuristic", "false"),
        ("diff.context", "0"),
        ("diff.orderFile", "../order"),
        ("color.ui", "always"),
    ],
)
def test_report_does_not_depend_on_git_config(work: Repo, key: str, value: str) -> None:
    expected = adg(work.root, "--base", "base", "--format", "json")
    if key == "diff.orderFile":
        value = str(work.root.parent / "order")
    assert adg(work.root, "--base", "base", "--format", "json", **config(key, value)) == expected


def test_report_does_not_depend_on_a_textconv_driver(work: Repo) -> None:
    expected = adg(work.root, "--base", "base", "--format", "json")
    (work.root / ".git/info/attributes").write_text("*.py diff=upper\n", encoding="utf-8")
    env = config("diff.upper.textconv", f'"{Path(sys.executable).as_posix()}" -c "print(1)"')
    assert adg(work.root, "--base", "base", "--format", "json", **env) == expected


@pytest.mark.parametrize("key", ["diff.noprefix", "diff.mnemonicPrefix"])
def test_diff_file_made_with_other_prefixes(work: Repo, tmp_path: Path, key: str) -> None:
    patch = tmp_path / "pr.diff"
    patch.write_text(git(work.root, "-c", f"{key}=true", "diff", "--cached", "base"), encoding="utf-8")
    assert paths(adg(work.root, "--diff", str(patch), "--format", "json")[1]) == ALL


def test_repeated_runs_are_identical(work: Repo) -> None:
    for args in (["--explain"], ["--format", "json"], ["--format", "sarif"]):
        runs = {adg(work.root, "--base", "base", *args, PYTHONHASHSEED=seed) for seed in ("0", "1", "2")}
        assert len(runs) == 1


def test_stdout_that_cannot_encode_a_path(work: Repo) -> None:
    code, expected = adg(work.root, "--base", "base", "--format", "json")
    got = adg(work.root, "--base", "base", "--format", "json", PYTHONIOENCODING="cp1252")
    assert (got[0], json.loads(got[1])) == (code, json.loads(expected))
    for args in ([], ["--explain"]):
        code, out = adg(work.root, "--base", "base", *args, PYTHONIOENCODING="cp1252")
        assert code == 1
        assert rb"b/\u0438\u043c\u044f \u0444\u0430\u0439\u043b\u0430.py:5  ADG002" in out


def test_a_file_in_another_encoding_does_not_stop_the_scan(work: Repo) -> None:
    work.write({"notes.txt": "caf\xe9\n".encode("latin-1"), "mac.txt": b"one\r+two\rthree\n"})
    git(work.root, "add", "-A")
    code, out = adg(work.root, "--base", "base", "--format", "json")
    assert (code, paths(out)) == (1, ALL)


def test_unknown_ref_shows_the_message_from_git(work: Repo, capfd: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--base", "no-such-ref", "--root", str(work.root)]) == 2
    err = capfd.readouterr().err
    assert "no-such-ref" in err
    assert "Command '" not in err


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_line_numbers_match_the_code_after_unusual_separators(repo: Repo, newline: str) -> None:
    """Form feeds and U+2028 are not line ends for git or Python, but are for str.splitlines()."""
    pre = 'import subprocess\n\x0c\nMARK = "a\u2028b"\n\n\ndef run(cmd):\n    return subprocess.run(cmd, timeout=5)\n'
    post = pre.replace("cmd, timeout=5", "cmd, check=True") + "\n\ndef add(x, xs=[]):\n    xs.append(x)\n"
    repo.write({"pyproject.toml": PYPROJECT, "m.py": pre.replace("\n", newline)})
    repo.commit()
    repo.write({"m.py": post.replace("\n", newline)})
    report = scan(repo.diff(), MemorySource(repo.files()))
    got = [(f.rule_id.value, f.location.start_line, f.location.snippet) for f in report.findings]
    assert got == [
        ("ADG009", 10, "def add(x, xs=[]):"),
        ("ADG008", 7, "return subprocess.run(cmd, check=True)"),
    ]
    assert report.findings[1].location.start_column == 12


def test_utf8_bom_is_not_a_syntax_error(repo: Repo) -> None:
    repo.write({"pyproject.toml": PYPROJECT})
    repo.commit()
    repo.write({"m.py": "\ufeff" + BLOCKING})
    report = scan(repo.diff(), MemorySource(repo.files()))
    assert report.parse_issues == []
    assert [(f.rule_id.value, f.location.start_line, f.confidence) for f in report.findings] == [("ADG002", 5, 0.95)]
