"""Where post-image file contents come from: the work tree, the git index, a revision, or memory."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, runtime_checkable

__all__ = [
    "FileSource",
    "GitError",
    "GitIndexSource",
    "GitRevSource",
    "InMemorySource",
    "WorktreeSource",
    "run_git",
]


class GitError(RuntimeError):
    """A git command failed."""


@runtime_checkable
class FileSource(Protocol):
    def read(self, path: str) -> str | None:
        """Return the post-image text of ``path``, or ``None`` if it does not exist."""
        ...

    def list_files(self) -> tuple[str, ...]:
        """Return every file path in the post-image snapshot (POSIX, repo-relative)."""
        ...


def run_git(root: Path, *args: str) -> str:
    try:
        completed = subprocess.run(  # noqa: S603 - argv list, no shell
            ["git", "-C", str(root), *args],  # noqa: S607 - git resolved from PATH by design
            check=True,
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise GitError("git executable not found") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {stderr}") from exc
    return completed.stdout.decode("utf-8", errors="replace")


def _split_nul(output: str) -> tuple[str, ...]:
    return tuple(sorted({item for item in output.split("\0") if item}))


class InMemorySource:
    """Files held in a mapping; used by tests and the evaluation harness."""

    def __init__(self, files: Mapping[str, str]) -> None:
        self._files = dict(files)

    def read(self, path: str) -> str | None:
        return self._files.get(path)

    def list_files(self) -> tuple[str, ...]:
        return tuple(sorted(self._files))


class WorktreeSource:
    """Files as they are on disk under ``root``."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def read(self, path: str) -> str | None:
        target = self.root / path
        try:
            return target.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return None

    def list_files(self) -> tuple[str, ...]:
        try:
            out = run_git(self.root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        except GitError:
            files = (
                p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file()
            )
            return tuple(sorted(files))
        return _split_nul(out)


class GitIndexSource:
    """Files as staged in the git index (what ``git commit`` would record)."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def read(self, path: str) -> str | None:
        try:
            return run_git(self.root, "show", f":{path}")
        except GitError:
            return None

    def list_files(self) -> tuple[str, ...]:
        return _split_nul(run_git(self.root, "ls-files", "-z", "--cached"))


class GitRevSource:
    """Files at a git revision."""

    def __init__(self, root: Path, rev: str) -> None:
        self.root = root
        self.rev = rev

    def read(self, path: str) -> str | None:
        try:
            return run_git(self.root, "show", f"{self.rev}:{path}")
        except GitError:
            return None

    def list_files(self) -> tuple[str, ...]:
        return _split_nul(run_git(self.root, "ls-tree", "-r", "-z", "--name-only", self.rev))
