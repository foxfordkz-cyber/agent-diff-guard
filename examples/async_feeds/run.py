"""Scan two versions of a synthetic async change: the first draft, then the one after review.

    python examples/async_feeds/run.py

For each diff it copies `before/` to a temporary directory, applies the diff there with
`git apply` and runs `adg scan --explain`. It needs git and an installed agent-diff-guard, uses no
network and writes nothing to the repository. docs/tutorial.md shows this output and reads it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED = {"first-draft.diff": 1, "after-review.diff": 0}  # diff -> exit code of `adg scan`


def scan(diff: Path) -> tuple[str, int]:
    """(stdout, exit code) of `adg scan --explain` on before/ with `diff` applied."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work"
        shutil.copytree(HERE / "before", work)
        subprocess.run(["git", "apply", str(diff)], cwd=work, check=True, timeout=60)
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_diff_guard.cli",
                "scan",
                "--diff",
                str(diff),
                "--root",
                str(work),
                "--explain",
            ],
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=60,
        )
    return done.stdout, done.returncode


def main() -> int:
    ok = True
    for name, expected in EXPECTED.items():
        stdout, code = scan(HERE / name)
        print(f"$ adg scan --diff {name} --root work --explain")
        print(stdout, end="")
        print(f"[exit code {code}]\n")
        ok &= code == expected
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
