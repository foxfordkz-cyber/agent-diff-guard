"""Running `git diff` for `adg scan --base` and the MCP server's `scan_diff`."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

# A ref or SHA: no leading '-' (it would be read as an option), no whitespace or shell syntax,
# no '..' (a range, not a ref). Pattern from ARCHITECTURE_SPEC.md section 7, plus the '..' check.
REF_PATTERN = r"^[\w./@^~][\w./@^~-]{0,199}$"
_REF = re.compile(REF_PATTERN)
GIT_TIMEOUT_SECONDS = 300
# The user's git config can change what `git diff` prints; the scan must not depend on it. Neither must it
# depend on .gitattributes, which the diff itself can change: `*.py -diff` hides a file without `--text`.
_DIFF = [
    *("diff", "--text", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=all"),
    *("--src-prefix=a/", "--dst-prefix=b/", "-M", "--merge-base"),
]
# The scanned repository's config and hooks can name programs for git to run. None of them may run.
_NO_PROGRAMS = ["-c", "core.fsmonitor=", "-c", f"core.hooksPath={os.devnull}"]


def valid_ref(ref: str) -> bool:
    return bool(_REF.fullmatch(ref)) and ".." not in ref


def _git(root: Path, *args: str, fetch: bool = True) -> str:
    done = subprocess.run(  # noqa: S603 - no shell; outside values are a validated ref and config keys after `-c`
        ["git", "-C", str(root), *_NO_PROGRAMS, *args],  # noqa: S607
        check=False,
        capture_output=True,
        stdin=subprocess.DEVNULL,  # the MCP server's stdin is its connection to the client
        # No protocol has this name, so none is allowed. GIT_NO_LAZY_FETCH says it better, but git before
        # 2.45 ignores it.
        env=None if fetch else {**os.environ, "GIT_ALLOW_PROTOCOL": "none"},
        timeout=GIT_TIMEOUT_SECONDS,
    )
    # Decoded here, not with text=True: that also turns a lone `\r` inside a line into a line end.
    out, err = (raw.decode("utf-8", errors="replace") for raw in (done.stdout, done.stderr))
    if done.returncode:
        raise subprocess.CalledProcessError(done.returncode, done.args, out, err)
    return out


def _no_filters(root: Path) -> list[str]:
    """Options that blank every configured clean filter. An attribute can name one for a changed file,
    and `git diff` would run it. They are blanked rather than refused, because `git lfs install`
    configures one for every repository of the user."""
    try:
        keys = _git(root, "config", "--null", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process|required)$")
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 1:  # no such key
            return []
        raise
    names = sorted(set(keys.split("\0")) - {""})
    if any("=" in name or "\ufffd" in name for name in names):  # `-c` would set another key than this one
        raise ValueError("git config has a filter whose name cannot be overridden, so git diff might run it")
    return [arg for name in names for arg in ("-c", f"{name}=")]


def merge_base_diff(root: Path, base: str, *, fetch: bool = True) -> tuple[str, Path]:
    """What this branch changes in Python files: the work tree against merge-base(base, HEAD).

    Returns the diff and the top of the work tree, which its paths are relative to. `root` may be a
    subdirectory: then only that directory is compared. `fetch=False` keeps git from downloading the
    objects a partial clone lacks, with a transport command that the repository's config can name.
    """
    if not valid_ref(base):
        raise ValueError(f"invalid ref: {base!r}")
    top = Path(_git(root, "rev-parse", "--show-toplevel").removesuffix("\n"))
    options = [*_no_filters(root), "--glob-pathspecs", *_DIFF]
    return _git(root, *options, base, "--", "**/*.py", fetch=fetch), top
