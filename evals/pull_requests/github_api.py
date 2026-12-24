"""Reads pull requests of public projects through the GitHub API, by way of the `gh` command, and keeps every
answer in a folder. Nothing is cloned, installed or run."""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

Row = dict[str, Any]


class GitHub:
    def __init__(self, cache: Path) -> None:
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)

    def get(self, path: str, accept: str = "application/vnd.github+json") -> bytes:
        kept = self.cache / hashlib.sha256(f"{accept} {path}".encode()).hexdigest()
        if not kept.exists():
            command = ["gh", "api", "--method", "GET", "-H", f"Accept: {accept}", path]
            done = subprocess.run(command, capture_output=True, timeout=120)
            if done.returncode:
                raise RuntimeError(f"{path}: {done.stderr.decode(errors='replace').strip()}")
            kept.write_bytes(done.stdout)
        return kept.read_bytes()

    def query(self, text: str, **values: str) -> Row:
        fields = [part for name, value in values.items() for part in ("-f", f"{name}={value}")]
        command = ["gh", "api", "graphql", "-f", f"query={text}", *fields]
        done = subprocess.run(command, capture_output=True, timeout=120)
        if done.returncode:
            raise RuntimeError(done.stderr.decode(errors="replace").strip())
        data: Row = json.loads(done.stdout)["data"]
        return data

    def diff(self, repo: str, number: int) -> str:
        """The change as the pull request page shows it: from the merge base to the last commit."""
        return self.get(f"repos/{repo}/pulls/{number}", "application/vnd.github.diff").decode("utf-8", "replace")


class Tree(Mapping[str, str]):
    """The files of one commit: the list at once, a file's text when it is asked for."""

    def __init__(self, github: GitHub, repo: str, sha: str) -> None:
        self.github, self.repo = github, repo
        answer = json.loads(github.get(f"repos/{repo}/git/trees/{sha}?recursive=1"))
        self.truncated: bool = answer["truncated"]
        self.blobs = {entry["path"]: entry["sha"] for entry in answer["tree"] if entry["type"] == "blob"}

    def __getitem__(self, path: str) -> str:
        raw = self.github.get(f"repos/{self.repo}/git/blobs/{self.blobs[path]}", "application/vnd.github.raw+json")
        return raw.decode("utf-8", errors="replace")

    def __iter__(self) -> Iterator[str]:
        return iter(self.blobs)

    def __len__(self) -> int:
        return len(self.blobs)
