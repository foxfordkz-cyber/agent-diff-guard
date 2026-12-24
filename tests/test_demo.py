"""`adg demo`, and the picture of its output in the README."""

import subprocess
import sys
from pathlib import Path

import pytest

from agent_diff_guard.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_demo_needs_no_repository_and_exits_like_a_failed_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["demo"]) == 1
    out = capsys.readouterr().out
    for finding in ("py:13  ADG004 high", "py:15  ADG002 high", "py:15  ADG008 medium", "py:16  ADG001 medium"):
        assert f"app/reports.{finding}" in out
    assert "findings: 4," in out
    assert "Exit code 1: " in out
    # the numbers in front of the code are the ones in the findings
    assert "  16 +     except Exception:" in out


def test_the_picture_in_the_readme_is_what_the_demo_prints() -> None:
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "render_demo.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert "](docs/demo.svg)" in (ROOT / "README.md").read_text(encoding="utf-8")
