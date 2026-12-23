from __future__ import annotations

import pytest
from conftest import Repo, git

from agent_diff_guard.diff_parser import DiffParseError, parse_unified_diff


def by_path(diff: str) -> dict[str, tuple[str, list[int], str | None, bool]]:
    return {f.path: (f.status, sorted(f.added_lines), f.old_path, f.is_binary) for f in parse_unified_diff(diff)}


def test_git_diff_statuses_and_added_lines(repo: Repo) -> None:
    repo.write(
        {
            "keep.py": "a\nb\nc\nd\n",
            "gone.py": "x\n",
            "old name.py": "".join(f"line {i}\n" for i in range(20)),
            "img.bin": b"\x00\x01",
        }
    )
    repo.commit()
    (repo.root / "gone.py").unlink()
    (repo.root / "old name.py").rename(repo.root / "new name.py")
    repo.write(
        {
            "keep.py": "a\nB\nc\nd\ne",  # last line without trailing newline
            "new name.py": "".join(f"line {i}\n" for i in range(19)) + "changed\n",
            "café.py": "x = 1\n",
            "img.bin": b"\x00\x02",
        }
    )
    files = by_path(repo.diff())
    assert files["keep.py"] == ("modified", [2, 5], "keep.py", False)
    assert files["gone.py"] == ("deleted", [], "gone.py", False)
    assert files["new name.py"] == ("renamed", [20], "old name.py", False)
    assert files["café.py"] == ("added", [1], None, False)  # git quotes and octal-escapes this path
    assert files["img.bin"][3] is True


def test_crlf_input_and_windows_separators_become_posix() -> None:
    diff = (
        "--- a\\pkg\\mod.py\t2026-01-01 00:00:00\r\n"
        "+++ b\\pkg\\mod.py\t2026-01-01 00:00:01\r\n"
        "@@ -1 +1,2 @@\r\n"
        " x = 1\r\n"
        "+y = 2\r\n"
    )
    [fd] = parse_unified_diff(diff)
    assert fd.path == "pkg/mod.py"
    assert fd.added_lines == {2}


def test_plain_diff_u_with_several_files_and_omitted_counts() -> None:
    diff = "--- a/one.py\n+++ b/one.py\n@@ -3 +3 @@\n-old\n+new\n--- a/two.py\n+++ b/two.py\n@@ -0,0 +1 @@\n+z\n"
    assert by_path(diff) == {
        "one.py": ("modified", [3], "one.py", False),
        "two.py": ("modified", [1], "two.py", False),
    }


def test_mode_only_change_has_no_hunks() -> None:
    diff = "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n"
    assert by_path(diff) == {"run.sh": ("modified", [], "run.sh", False)}


@pytest.mark.parametrize(
    "body",
    [
        "@@ -1,2 +1,2 @@\n x\n",  # hunk ends before its declared length
        "@@ -1 +1 @@\n-x\n+y\n+z\n",  # one line more than declared
        "@@ -1 +1 @@\n*x\n",  # not a diff line
    ],
)
def test_malformed_hunks_raise_instead_of_guessing(body: str) -> None:
    with pytest.raises(DiffParseError):
        parse_unified_diff("--- a/f.py\n+++ b/f.py\n" + body)


@pytest.mark.parametrize("config", ["diff.noprefix=false", "diff.noprefix=true", "diff.mnemonicPrefix=true"])
def test_paths_under_every_git_prefix_setting(repo: Repo, config: str) -> None:
    """`a`, `b` and `w` are real directories here, so a prefix cannot be guessed from the path alone."""
    text = "".join(f"line {i}\n" for i in range(20))
    repo.write({"b/mod.py": "x\n", "a/moved.py": text, "w/gone.py": "old\n", "b/run.sh": "x\n", "a/café.py": "x\n"})
    repo.commit()
    (repo.root / "w/gone.py").unlink()
    (repo.root / "a/moved.py").rename(repo.root / "b/moved.py")
    repo.write({"b/mod.py": "y\n", "b/moved.py": text + "end\n", "w/new file.py": "x\n", "a/café.py": "y\n"})
    git(repo.root, "add", "-A")
    git(repo.root, "update-index", "--chmod=+x", "b/run.sh")
    assert by_path(git(repo.root, "-c", config, "diff", "--cached", "-M")) == {
        "a/café.py": ("modified", [1], "a/café.py", False),
        "b/mod.py": ("modified", [1], "b/mod.py", False),
        "b/moved.py": ("renamed", [21], "a/moved.py", False),
        "b/run.sh": ("modified", [], "b/run.sh", False),
        "w/gone.py": ("deleted", [], "w/gone.py", False),
        "w/new file.py": ("added", [1], None, False),
    }


@pytest.mark.parametrize("line", ["line {}\n", "\x0c line {} \u2028 \x85 \x1c\n"])
def test_pre_image_is_rebuilt_from_the_post_image_and_hunks(repo: Repo, line: str) -> None:
    before = "".join(line.format(i) for i in range(30))
    after = before.replace(line.format(2), "").replace(line.format(15), "changed\nadded\n") + "tail\n"
    repo.write({"m.py": before})
    repo.commit()
    repo.write({"m.py": after, "new.py": "x = 1\n"})
    files = {f.path: f for f in parse_unified_diff(repo.diff())}
    assert files["m.py"].pre_image(after) == before
    assert files["new.py"].pre_image("x = 1\n") is None
