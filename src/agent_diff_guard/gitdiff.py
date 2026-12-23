"""Running `git diff` for `adg scan --base` and the MCP server's `scan_diff`."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

# A ref or SHA: no leading '-' (it would be read as an option), no whitespace or shell syntax,
# no '..' (a range, not a ref). Pattern from ARCHITECTURE_SPEC.md section 7, plus the '..' check.
REF_PATTERN = r"^[\w./@^~][\w./@^~-]{0,199}$"
_REF = re.compile(REF_PATTERN)
GIT_TIMEOUT_SECONDS = 300
# The user's git config can change what `git diff` prints; the scan must not depend on it.
_DIFF = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--src-prefix=a/", "--dst-prefix=b/"]


def valid_ref(ref: str) -> bool:
    return bool(_REF.fullmatch(ref)) and ".." not in ref


def _git(root: Path, *args: str) -> str:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell; the only outside value is a validated ref
        ["git", "-C", str(root), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",  # the diff of a file that is not UTF-8
        timeout=GIT_TIMEOUT_SECONDS,
    )
    return out.stdout


def merge_base_diff(root: Path, base: str) -> tuple[str, Path]:
    """What this branch changes: the work tree against merge-base(base, HEAD).

    Returns the diff and the top of the work tree, which its paths are relative to. `root` may be a
    subdirectory: then only that directory is compared.
    """
    if not valid_ref(base):
        raise ValueError(f"invalid ref: {base!r}")
    top = Path(_git(root, "rev-parse", "--show-toplevel").removesuffix("\n"))
    return _git(root, *_DIFF, "-M", "--merge-base", base, "--", "."), top
