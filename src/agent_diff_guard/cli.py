"""`adg scan` and `adg eval`.

Exit codes: 0 gate passed or warned, 1 a finding at or above --fail-on, 2 usage or diff error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from agent_diff_guard.diff_parser import DiffParseError, parse_unified_diff
from agent_diff_guard.engine import DirSource, scan
from agent_diff_guard.evaluate import render_table, run
from agent_diff_guard.models import AuditReport, Severity
from agent_diff_guard.sarif import to_sarif


def _git_diff(root: Path, base: str) -> str:
    if base.startswith("-"):
        raise ValueError(f"invalid ref: {base!r}")
    # merge-base of `base` and HEAD, compared with the work tree: what this branch changes.
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell; the ref cannot be an option
        ["git", "-C", str(root), "diff", "--no-color", "--no-ext-diff", "-M", "--merge-base", base, "--"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return out.stdout


def _render_text(report: AuditReport) -> str:
    lines = [
        f"{f.location.path}:{f.location.start_line}  {f.rule_id.value} {f.severity.value:<8} {f.message}"
        for f in report.findings
    ]
    lines += [f"{p.path}: not analysed ({p.message})" for p in report.parse_issues]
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
            diff_text = _git_diff(root, args.base)
        source = DirSource(root)
        report = scan(diff_text, source, fail_on=Severity(args.fail_on))
        if args.llm:
            report = _verify(args, report, source, diff_text)
    except ImportError:
        print('adg: the anthropic verifier needs the extra: pip install "agent-diff-guard[llm]"', file=sys.stderr)
        return 2
    except (DiffParseError, ValueError, OSError, subprocess.CalledProcessError) as exc:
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


def _verify(args: argparse.Namespace, report: AuditReport, source: DirSource, diff_text: str) -> AuditReport:
    from agent_diff_guard.verify import Budget, default_token_budget, prices_from_env, verifier_from_env, verify_report

    verifier = verifier_from_env()
    added = sum(len(fd.added_lines) for fd in parse_unified_diff(diff_text))
    budget = Budget(
        max_tokens=args.llm_max_tokens if args.llm_max_tokens is not None else default_token_budget(added),
        max_calls=args.llm_max_calls,
        max_cost_usd=args.llm_max_cost_usd,
        prices=prices_from_env(),
    )
    files = {f.location.path: source.read(f.location.path) for f in report.findings}
    return verify_report(report, files, verifier, budget)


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

    e = sub.add_parser("eval", help="score the rules on a labelled dataset")
    e.add_argument("dataset", help="path to evals/dataset.json")
    e.set_defaults(func=_eval)

    args = parser.parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
