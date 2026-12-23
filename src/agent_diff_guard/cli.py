"""`adg scan` and `adg eval`.

Exit codes: 0 gate passed or warned, 1 a finding at or above --fail-on, 2 usage or diff error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from agent_diff_guard import __version__
from agent_diff_guard.diff_parser import DiffParseError
from agent_diff_guard.engine import DirSource, scan
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.gitdiff import merge_base_diff
from agent_diff_guard.models import AuditReport, Severity
from agent_diff_guard.sarif import to_sarif


def _render_text(report: AuditReport) -> str:
    lines = [
        f"{f.location.path}:{f.location.start_line}  {f.rule_id.value} {f.severity.value:<8} {f.message}"
        for f in report.findings
    ]
    lines += [f"{p.path}: not analysed ({p.message})" for p in report.parse_issues]
    lines.append(
        f"findings: {len(report.findings)}, files scanned: {len(report.files_scanned)}, "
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
            diff_text = merge_base_diff(root, args.base)
        report = scan(diff_text, DirSource(root), fail_on=Severity(args.fail_on))
    except (DiffParseError, ValueError, OSError, subprocess.SubprocessError) as exc:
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


def _mcp(args: argparse.Namespace) -> int:
    try:
        from agent_diff_guard.mcp_server import main as serve
    except ImportError:
        print('adg: the MCP server needs the extra: pip install "agent-diff-guard[mcp]"', file=sys.stderr)
        return 2
    serve([Path(p) for p in args.allow_root] or None)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adg", description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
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

    m = sub.add_parser("mcp", help="run the MCP server on stdio (needs the [mcp] extra)")
    m.add_argument(
        "--allow-root",
        action="append",
        default=[],
        metavar="DIR",
        help="directory scan_diff may read (repeatable; default: $ADG_ALLOWED_ROOTS, else the current directory)",
    )
    m.set_defaults(func=_mcp)

    args = parser.parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
