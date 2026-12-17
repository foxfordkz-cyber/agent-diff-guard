from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from agent_diff_guard.sources import (
    GitError,
    GitIndexSource,
    GitRevSource,
    InMemorySource,
    WorktreeSource,
)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(root: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "app.py").write_text("v = 1\n")
    (tmp_path / ".gitignore").write_text("ignored.py\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    (tmp_path / "app.py").write_text("v = 2\n")
    _git(tmp_path, "add", "app.py")
    (tmp_path / "app.py").write_text("v = 3\n")
    (tmp_path / "new file.py").write_text("n = 1\n")
    (tmp_path / "ignored.py").write_text("i = 1\n")
    return tmp_path


def test_in_memory_source() -> None:
    source = InMemorySource({"b.py": "b", "a.py": "a"})
    assert source.read("a.py") == "a"
    assert source.read("missing.py") is None
    assert source.list_files() == ("a.py", "b.py")


@needs_git
def test_worktree_index_and_revision_see_different_versions(repo: Path) -> None:
    assert WorktreeSource(repo).read("app.py") == "v = 3\n"
    assert GitIndexSource(repo).read("app.py") == "v = 2\n"
    assert GitRevSource(repo, "HEAD").read("app.py") == "v = 1\n"
    assert GitRevSource(repo, "HEAD").read("new file.py") is None


@needs_git
def test_file_listings_respect_gitignore(repo: Path) -> None:
    worktree = WorktreeSource(repo).list_files()
    assert "new file.py" in worktree
    assert "ignored.py" not in worktree
    assert GitIndexSource(repo).list_files() == (".gitignore", "app.py")
    assert GitRevSource(repo, "HEAD").list_files() == (".gitignore", "app.py")


@needs_git
def test_bad_revision_raises(repo: Path) -> None:
    with pytest.raises(GitError):
        GitRevSource(repo, "no-such-rev").list_files()


def test_worktree_outside_git_falls_back_to_filesystem(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "m.py").write_text("x = 1\n")
    source = WorktreeSource(tmp_path)
    assert source.list_files() == ("pkg/m.py",)
    assert source.read("pkg/m.py") == "x = 1\n"
    assert source.read("../escape.py") is None
