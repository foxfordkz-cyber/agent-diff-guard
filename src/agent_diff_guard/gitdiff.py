"""Running `git diff` for `adg scan --base` and the MCP server's `scan_diff`."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

# A ref or SHA: no leading '-' (it would be read as an option), no whitespace or shell syntax,
# no '..' (a range, not a ref). Pattern from ARCHITECTURE_SPEC.md section 7, plus the '..' check.
REF_PATTERN = r"^[\w./@^~][\w./@^~-]{0,199}$"
_REF = re.compile(REF_PATTERN)
GIT_TIMEOUT_SECONDS = 120


def valid_ref(ref: str) -> bool:
    return bool(_REF.fullmatch(ref)) and ".." not in ref


def merge_base_diff(root: Path, base: str) -> str:
    """`git diff` of the work tree against merge-base(base, HEAD): what this branch changes."""
    if not valid_ref(base):
        raise ValueError(f"invalid ref: {base!r}")
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell; the ref is validated above
        ["git", "-C", str(root), "diff", "--no-color", "--no-ext-diff", "-M", "--merge-base", base, "--"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=GIT_TIMEOUT_SECONDS,
    )
    return out.stdout
