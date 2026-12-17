"""Fixtures: scan a snippet as a newly added file and check where a rule fires."""

from __future__ import annotations

import textwrap
from collections.abc import Mapping

import pytest

from agent_diff_guard.engine import scan
from agent_diff_guard.models import Finding
from agent_diff_guard.rules import select_rules
from agent_diff_guard.sources import InMemorySource
from tests.helpers import (
    DEFAULT_MANIFEST,
    HIT_MARKER,
    CheckCode,
    ScanCode,
    added_file_diff,
)


@pytest.fixture
def scan_code() -> ScanCode:
    def run(
        code: str,
        rule: str,
        *,
        path: str = "app/module.py",
        extra_files: Mapping[str, str] | None = None,
        manifest: str | None = DEFAULT_MANIFEST,
    ) -> list[Finding]:
        text = textwrap.dedent(code)
        files = {path: text, **(extra_files or {})}
        if manifest is not None:
            files.setdefault("pyproject.toml", manifest)
        result = scan(
            added_file_diff(path, text), InMemorySource(files), rules=select_rules([rule])
        )
        assert not result.parse_issues, result.parse_issues
        return list(result.findings)

    return run


@pytest.fixture
def check(scan_code: ScanCode) -> CheckCode:
    """Assert that ``rule`` fires exactly on the lines marked ``# hit`` (and nowhere else)."""

    def run(code: str, rule: str, **kwargs: object) -> None:
        text = textwrap.dedent(code)
        expected = [
            number
            for number, line in enumerate(text.splitlines(), start=1)
            if line.rstrip().endswith(HIT_MARKER)
        ]
        found = scan_code(text, rule, **kwargs)
        assert [f.line for f in found] == expected
        assert all(f.rule_id == rule for f in found)

    return run
