import re
from importlib.metadata import version
from pathlib import Path

import pytest

from agent_diff_guard import __version__
from agent_diff_guard.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_version_flag_prints_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"adg {__version__}"


def test_installed_metadata_matches_the_source_version() -> None:
    # pyproject.toml reads the version from __init__.py; a reinstall is needed after a bump.
    assert version("agent-diff-guard") == __version__


def test_changelog_has_a_section_for_the_current_version() -> None:
    headings = re.findall(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE)
    assert headings[0] == __version__


def test_package_ships_a_typed_marker() -> None:
    assert (ROOT / "src" / "agent_diff_guard" / "py.typed").is_file()
