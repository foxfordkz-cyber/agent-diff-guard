"""`adg scan`, `adg demo`, `adg eval` and `adg mcp`.

Exit codes: 0 gate passed or warned, 1 a finding at or above --fail-on or a changed Python file that
could not be analysed, 2 usage or diff error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from agent_diff_guard import __version__
from agent_diff_guard.diff_parser import DiffParseError, parse_unified_diff
from agent_diff_guard.engine import DirSource, MemorySource, scan, visible
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.gitdiff import merge_base_diff
from agent_diff_guard.models import AuditReport, Severity, not_analysed
from agent_diff_guard.sarif import to_sarif

# Not on PyPI, where another project has the name: `pip install agent-diff-guard` installs that one.
REPOSITORY = "git+https://github.com/foxfordkz-cyber/agent-diff-guard"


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
    if not report.files_scanned and not report.parse_issues:
        lines.append(
            "Nothing was checked: the diff changes no Python file. With --base, a new file counts after `git add`."
        )
    v = report.verification
    if v is not None:
        verdicts = Counter(r.verdict for r in v.records)
        cost = f", ${v.cost_usd:.4f}" if v.cost_usd is not None else ""
        tokens = v.input_tokens + v.output_tokens
        lines.append(
            f"llm verifier ({v.provider} {v.model}): {v.calls} call(s), {tokens} tokens{cost}; "
            + ", ".join(f"{k} {n}" for k, n in sorted(verdicts.items()))
            + (f"; stopped by {', '.join(v.stopped)}" if v.stopped else "")
        )
    counts = f"findings: {len(report.findings)}, "
    if report.suppressed:
        counts += f"suppressed: {len(report.suppressed)}, "
    unseen = len(not_analysed(report.parse_issues, report.files_scanned))
    lines.append(
        f"{counts}files scanned: {len(report.files_scanned)}, "
        f"gate: {report.gate.upper()} (fail-on: {report.fail_on.value}"
        + (f"; {unseen} changed Python file(s) not analysed)" if unseen else ")")
    )
    return "\n".join(map(visible, lines))


def _print(out: str, output_format: str) -> None:
    """print(), also when stdout cannot encode a path or a snippet (cp1252 on a Windows pipe)."""
    encoding = sys.stdout.encoding or "utf-8"
    try:
        out.encode(encoding)
    except UnicodeEncodeError:
        if output_format == "json":  # the same document in ASCII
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
            diff_text, root = merge_base_diff(root, args.base)
        source = DirSource(root)
        report = scan(diff_text, source, fail_on=Severity(args.fail_on))
        if args.llm:
            report = _verify(args, report, source, diff_text)
    except ImportError:
        print(f'adg: the anthropic verifier needs: pip install "agent-diff-guard[llm] @ {REPOSITORY}"', file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(f"adg: {(exc.stderr or str(exc)).strip()}", file=sys.stderr)
        return 2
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
        _print(out, args.format)
    return 1 if report.gate == "fail" else 0


def _verify(args: argparse.Namespace, report: AuditReport, source: DirSource, diff_text: str) -> AuditReport:
    from agent_diff_guard.verify import Budget, default_token_budget, prices_from_env, verifier_from_env, verify_report

    verifier = verifier_from_env()
    added = sum(len(fd.added_lines) for fd in parse_unified_diff(diff_text) if fd.path.endswith(".py"))
    budget = Budget(
        max_tokens=args.llm_max_tokens if args.llm_max_tokens is not None else default_token_budget(added),
        max_calls=args.llm_max_calls,
        max_cost_usd=args.llm_max_cost_usd,
        prices=prices_from_env(),
    )
    files = {f.location.path: source.read(f.location.path) for f in report.findings}
    return verify_report(report, files, verifier, budget)


def _demo(args: argparse.Namespace) -> int:
    """Scan the small bad diff that ships with adg, in memory: no repository, no git, no network."""
    diff = Path(__file__).with_name("demo.diff").read_text(encoding="utf-8")
    change = parse_unified_diff(diff)[0]
    body = diff.partition(" @@\n")[2].splitlines()  # the hunk covers the whole file and removes nothing
    report = scan(diff, MemorySource({change.path: "\n".join(line[1:] for line in body) + "\n"}), fail_on=Severity.HIGH)
    code = 1 if report.gate == "fail" else 0
    print(f"A pull request adds these lines to {change.path} (a made-up example that ships with adg):\n")
    for n in sorted(change.added_lines):
        if text := body[n - 1][1:]:
            print(f"{n:>4} + {text}")
    print(f"\nadg scan reports:\n\n{_render_text(report)}\n")
    print(f"Exit code {code}: a finding at or above --fail-on, which fails CI. 0 is none, 2 is bad input.")
    print("To check your own branch, run in its repository: adg scan --base origin/main")
    return code


def _eval(args: argparse.Namespace) -> int:
    try:
        table = render_table(run(Path(args.dataset)))
    except FileNotFoundError as exc:
        print(
            f"adg: {exc.filename} was not found. The eval cases are not in the installed package: "
            "clone the repository and run this in it.",
            file=sys.stderr,
        )
        return 2
    print(table)
    return 0


def _mcp(args: argparse.Namespace) -> int:
    try:
        from agent_diff_guard.mcp_server import main as serve
    except ImportError:
        print(f'adg: the MCP server needs: pip install "agent-diff-guard[mcp] @ {REPOSITORY}"', file=sys.stderr)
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
    llm = p.add_argument_group("LLM verifier (ADG_LLM_PROVIDER=mock|anthropic; can only confirm or downgrade)")
    llm.add_argument("--llm", action="store_true", help="ask the verifier about uncertain findings")
    llm.add_argument(
        "--llm-max-tokens", type=int, metavar="N", help="token budget (default: 6000 + 25 per added line, max 80000)"
    )
    llm.add_argument("--llm-max-calls", type=int, default=8, metavar="N", help="call cap (default: 8)")
    llm.add_argument(
        "--llm-max-cost-usd",
        type=float,
        metavar="USD",
        help="cost cap; needs ADG_LLM_PRICE_INPUT_PER_MTOK and ADG_LLM_PRICE_OUTPUT_PER_MTOK",
    )
    p.set_defaults(func=_scan)

    d = sub.add_parser("demo", help="scan a small bad diff that ships with adg, to see what a report looks like")
    d.set_defaults(func=_demo)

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
