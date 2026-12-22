"""`adg scan` and `adg eval`.

Exit codes: 0 gate passed or warned, 1 a finding at or above --fail-on, 2 usage or diff error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from agent_diff_guard.diff_parser import DiffParseError
from agent_diff_guard.engine import DirSource, scan
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.models import AuditReport, Severity
from agent_diff_guard.sarif import to_sarif

GIT_TIMEOUT_SECONDS = 300


def _git(root: Path, *args: str) -> str:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell; the ref cannot be an option
        ["git", "-C", str(root), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",  # the diff of a file that is not UTF-8
        timeout=GIT_TIMEOUT_SECONDS,
    )
    return out.stdout


# The user's git config can change what `git diff` prints; the scan must not depend on it.
_DIFF = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--src-prefix=a/", "--dst-prefix=b/"]


def _git_diff(root: Path, base: str) -> tuple[str, Path]:
    """(diff, top of the work tree its paths are relative to). `root` may be a subdirectory: then
    only that directory is scanned."""
    if base.startswith("-"):
        raise ValueError(f"invalid ref: {base!r}")
    top = Path(_git(root, "rev-parse", "--show-toplevel").removesuffix("\n"))
    # merge-base of `base` and HEAD, compared with the work tree: what this branch changes.
    return _git(root, *_DIFF, "-M", "--merge-base", base, "--", "."), top


def _render_text(report: AuditReport) -> str:
    lines = [
        f"{f.location.path}:{f.location.start_line}  {f.rule_id.value} {f.severity.value:<8} {f.message}"
        for f in report.findings
    ]
    for s in report.suppressed:
        f = s.finding
        lines.append(f"{f.location.path}:{f.location.start_line}  {f.rule_id.value} suppressed: {s.reason}")
    for p in report.parse_issues:
        how = "partly analysed" if p.path in report.files_scanned else "not analysed"
        lines.append(f"{p.path}: {how} ({p.message})")
    counts = f"findings: {len(report.findings)}, "
    if report.suppressed:
        counts += f"suppressed: {len(report.suppressed)}, "
    lines.append(
        f"{counts}files scanned: {len(report.files_scanned)}, "
        f"gate: {report.gate.upper()} (fail-on: {report.fail_on.value})"
    )
    return "\n".join(lines)


def _scan(args: argparse.Namespace) -> int:
    root = Path(args.root)
    try:
        if args.diff:
            raw = sys.stdin.buffer.read() if args.diff == "-" else Path(args.diff).read_bytes()
            diff_text = raw.decode("utf-8", errors="replace")
        else:
            diff_text, root = _git_diff(root, args.base)
        report = scan(diff_text, DirSource(root), fail_on=Severity(args.fail_on))
    except subprocess.CalledProcessError as exc:
        print(f"adg: {(exc.stderr or str(exc)).strip()}", file=sys.stderr)
        return 2
    except (DiffParseError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"adg: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        out = report.model_dump_json(indent=2)
    elif args.format == "sarif":
        out = json.dumps(to_sarif(report), indent=2)
    else:
        out = _render_text(report)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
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
    p.add_argument("--root", default=".", help="repository root holding the post-image (default: .)")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("--output", metavar="FILE")
    p.add_argument("--fail-on", choices=[s.value for s in Severity if s != Severity.INFO], default="high")
    p.set_defaults(func=_scan)

    e = sub.add_parser("eval", help="score the rules on a labelled dataset")
    e.add_argument("dataset", help="path to evals/dataset.json")
    e.set_defaults(func=_eval)

    args = parser.parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
