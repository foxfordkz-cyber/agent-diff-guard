"""docs/tutorial.md and examples/async_feeds: the output shown there is the real output."""

from __future__ import annotations

import re
import subprocess
import sys

from conftest import ROOT

EXAMPLE = ROOT / "examples" / "async_feeds"


def test_tutorial_shows_the_real_output_of_the_example() -> None:
    proc = subprocess.run(
        [sys.executable, str(EXAMPLE / "run.py")], capture_output=True, text=True, encoding="utf-8", timeout=120
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    text = (ROOT / "docs" / "tutorial.md").read_text(encoding="utf-8")
    shown = re.findall(r"```console\n(.*?)```", text, flags=re.DOTALL)
    assert "\n".join(shown) == proc.stdout.removesuffix("\n")
    assert re.findall(r"^\[exit code (\d)\]$", proc.stdout, flags=re.MULTILINE) == ["1", "0"]


def test_tutorial_code_is_the_code_in_the_diffs() -> None:
    text = (ROOT / "docs" / "tutorial.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, flags=re.DOTALL)
    assert len(blocks) == 2
    for block, name in zip(blocks, ["first-draft.diff", "after-review.diff"], strict=True):
        diff = (EXAMPLE / name).read_text(encoding="utf-8")
        post = "".join(line[1:] + "\n" for line in diff.splitlines() if line[:1] in ("+", " "))
        assert block in post, name


def test_readme_excerpt_is_in_the_tutorial() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    [excerpt] = re.findall(r"--root work --explain\n\.\.\.\n(.*?)\n\.\.\.\n```", readme, flags=re.DOTALL)
    assert excerpt in (ROOT / "docs" / "tutorial.md").read_text(encoding="utf-8")


def test_relative_links_in_the_tutorial_exist() -> None:
    text = (ROOT / "docs" / "tutorial.md").read_text(encoding="utf-8")
    links = re.findall(r"\]\((?!https?://)([^)#]+)\)", text)
    assert links
    for link in links:
        assert (ROOT / "docs" / link).is_file(), link
