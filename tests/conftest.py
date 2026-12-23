from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

import pytest

from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.models import AuditReport, Finding

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (
    '[project]\nname = "demo"\nversion = "0"\n'
    'dependencies = ["requests", "PyYAML", "sqlalchemy", "fastapi", "flask", "django"]\n'
)
GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@localhost",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@localhost",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "core.autocrlf=false", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV
    )
    return out.stdout.decode()  # text=True would turn a lone carriage return into a line end


class Repo:
    """A throw-away git repository: commit a pre-image, change files, take the real `git diff`."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        git(root, "init", "--quiet")

    def write(self, files: Mapping[str, str | bytes]) -> None:
        for rel, content in files.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes) else content.encode())

    def commit(self) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "--allow-empty", "-m", "c")

    def diff(self) -> str:
        git(self.root, "add", "-A")
        return git(self.root, "diff", "--cached", "-M", "--no-color")

    def files(self) -> dict[str, str]:
        tracked = git(self.root, "ls-files").splitlines()
        return {p: (self.root / p).read_bytes().decode() for p in tracked}

    def files_on_disk(self) -> list[str]:
        return git(self.root, "ls-files").splitlines()


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


class ScanChange(Protocol):
    def __call__(self, post: Mapping[str, str], pre: Mapping[str, str] | None = None) -> AuditReport: ...


@pytest.fixture
def scan_change(repo: Repo) -> ScanChange:
    """scan_change(post, pre=None) -> AuditReport for the real diff from pre to post."""

    def run(post: Mapping[str, str], pre: Mapping[str, str] | None = None) -> AuditReport:
        repo.write({"pyproject.toml": PYPROJECT, **(pre or {})})
        repo.commit()
        repo.write(post)
        diff = repo.diff()
        return scan(diff, MemorySource(repo.files()))

    return run


def hits(report: AuditReport) -> list[tuple[str, int]]:
    return [(f.rule_id.value, f.location.start_line) for f in report.findings]


def only(report: AuditReport, rule: str) -> list[Finding]:
    return [f for f in report.findings if f.rule_id.value == rule]
