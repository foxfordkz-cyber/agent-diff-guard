"""`adg scan` and `adg eval`.

Exit codes: 0 gate passed or warned, 1 a finding at or above --fail-on, 2 usage or diff error.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from agent_diff_guard.diff_parser import DiffParseError, parse_unified_diff
from agent_diff_guard.engine import DirSource, scan
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.models import Severity
from agent_diff_guard.sarif import to_sarif
from agent_diff_guard.text_report import render_explained, render_text

# The user's git config must not change which lines count as added, or the paths and order in the
# report: each option overrides a `diff.*` setting (or a textconv driver) that would.
DIFF_OPTIONS = (
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--no-relative",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--submodule=short",
    "--diff-algorithm=default",
    "--indent-heuristic",
    "-O/dev/null",
    "-M",
)


def _git(root: Path, *args: str) -> bytes:
    # fixed argv, no shell; bytes, because a diff can hold files in any encoding
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True).stdout  # noqa: S603, S607


def _git_diff(root: Path, base: str) -> tuple[Path, str]:
    """(top level of the work tree, diff). The paths in a git diff are relative to the top level,
    so the files are read from there, whichever directory of the repository `root` is."""
    if base.startswith("-"):
        raise ValueError(f"invalid ref: {base!r}")
    top = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
    # merge-base of `base` and HEAD, compared with the work tree: what this branch changes.
    diff = _git(top, "diff", *DIFF_OPTIONS, "--merge-base", base, "--")
    return top, diff.decode("utf-8", errors="replace")


def _print(out: str, output_format: str) -> None:
    """print(), also when stdout cannot encode a path or a snippet (cp1252 on a Windows pipe)."""
    encoding = sys.stdout.encoding or "utf-8"
    try:
        out.encode(encoding)
    except UnicodeEncodeError:
        if output_format == "json":  # the same document with \\u escapes
            out = json.dumps(json.loads(out), indent=2)
        else:
            out = out.encode(encoding, errors="backslashreplace").decode(encoding)
    print(out)


def _scan(args: argparse.Namespace) -> int:
    root = Path(args.root)
    try:
        if args.diff:
            raw = sys.stdin.buffer.read() if args.diff == "-" else Path(args.diff).read_bytes()
            diff_text = raw.decode("utf-8", errors="replace")
        else:
            root, diff_text = _git_diff(root, args.base)
        source = DirSource(root)
        report = scan(diff_text, source, fail_on=Severity(args.fail_on))
    except subprocess.CalledProcessError as exc:
        print(f"adg: {exc.stderr.decode('utf-8', errors='replace').strip() or exc}", file=sys.stderr)
        return 2
    except (DiffParseError, ValueError, OSError) as exc:
        print(f"adg: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        out = report.model_dump_json(indent=2)
    elif args.format == "sarif":
        out = json.dumps(to_sarif(report), indent=2)
    elif args.explain:
        added = {fd.path: fd.added_lines for fd in parse_unified_diff(diff_text)}
        out = render_explained(report, added, source)
    else:
        out = render_text(report)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        _print(out, args.format)
    return 1 if report.gate == "fail" else 0


def _eval(args: argparse.Namespace) -> int:
    print(render_table(run(Path(args.dataset))))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adg", description=__doc__.splitlines()[0] if __doc__ else None)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="check the lines a diff adds")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--diff", metavar="FILE", help="unified diff file, or - for stdin")
    src.add_argument("--base", metavar="REF", help="diff the work tree against merge-base(REF, HEAD)")
    p.add_argument(
        "--root",
        default=".",
        help="directory the paths in --diff are relative to, holding the changed files; "
        "with --base, any directory of the repository (default: .)",
    )
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument(
        "--explain",
        action="store_true",
        help="text format only: show the changed lines, and why each rule matters and how to fix it",
    )
    p.add_argument("--output", metavar="FILE")
    p.add_argument("--fail-on", choices=[s.value for s in Severity if s != Severity.INFO], default="high")
    p.set_defaults(func=_scan)

    e = sub.add_parser("eval", help="score the rules on a labelled dataset")
    e.add_argument("dataset", help="path to evals/dataset.json")
    e.set_defaults(func=_eval)

    args = parser.parse_args(argv)
    if args.command == "scan" and args.explain and args.format != "text":
        p.error("--explain works with --format text only")
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
