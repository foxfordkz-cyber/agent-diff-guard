"""Scan the pull requests of prs.json and score the findings with the labels in labels.json.

Usage: python evals/pull_requests/run.py                       the numbers, from the labels alone
       python evals/pull_requests/run.py --cache /tmp/adg-prs  scan again first; needs `gh`, signed in

The scan is the one `adg scan --diff` makes: the pull request's own diff, and the files of its last commit.
It ends with 1 when a finding has no label, because the numbers would not be complete.
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from collections import Counter
from pathlib import Path

from github_api import GitHub, Row, Tree

from agent_diff_guard.engine import MemorySource, scan

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from real.run import ratio  # noqa: E402 - the same interval for every evaluation


def key(row: Row) -> tuple[str, int, str, str, int]:
    return row["repo"], row["number"], row["rule_id"], row["path"], row["line"]


def scan_all(github: GitHub, prs: list[Row]) -> list[Row]:
    rows: list[Row] = []
    for pr in prs:
        files = Tree(github, pr["repo"], pr["head_sha"])
        report = scan(github.diff(pr["repo"], pr["number"]), MemorySource(files))
        for f in report.findings:
            where = {"rule_id": f.rule_id.value, "path": f.location.path, "line": f.location.start_line}
            row = {"repo": pr["repo"], "number": pr["number"], **where, "severity": f.severity.value}
            rows.append({**row, "message": f.message})
        print(f"{pr['repo']:28} {pr['number']:7} {pr['py_lines_added']:5} lines, {len(report.findings):3} findings")
        for issue in report.parse_issues:
            print(f"    not checked: {issue.path}: {issue.message}")
    return rows


def score(title: str, rows: list[Row]) -> None:
    print(f"\n{title}")
    for rule in sorted({r["rule_id"] for r in rows}):
        n = Counter(r["label"] for r in rows if r["rule_id"] == rule)
        print(f"  {rule}: right {n['right']}, harmless {n['harmless']}, wrong {n['wrong']}")
    print(ratio("  not wrong", sum(r["label"] != "wrong" for r in rows), len(rows)))
    print(ratio("  right", sum(r["label"] == "right" for r in rows), len(rows)))
    gating = [r for r in rows if r["severity"] in ("high", "critical")]
    print(ratio("  not wrong, high or critical", sum(r["label"] != "wrong" for r in gating), len(gating)))


def main() -> int:
    warnings.simplefilter("ignore")  # SyntaxWarnings about the scanned code
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path)
    ap.add_argument("--save", type=Path, help="write the findings of this scan here")
    args = ap.parse_args()
    prs: list[Row] = json.loads((HERE / "prs.json").read_text(encoding="utf-8"))
    print(f"{len(prs)} pull requests, {sum(pr['py_lines_added'] for pr in prs):,} added lines of Python")
    rows = scan_all(GitHub(args.cache), prs) if args.cache else None
    if args.save and rows is not None:
        args.save.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8", newline="\n")
    labels_file = HERE / "labels.json"
    labels: list[Row] = json.loads(labels_file.read_text(encoding="utf-8"))["findings"] if labels_file.exists() else []
    score(f"first scan: {sum(r['first_scan'] for r in labels)} findings", [r for r in labels if r["first_scan"]])
    if rows is None:
        now = [r for r in labels if r["after_repairs"]]
        score(f"after the repairs, as recorded: {len(now)} findings", now)
        return 0
    known = {key(r): r for r in labels}
    labelled = [{**known[key(r)], "severity": r["severity"]} for r in rows if key(r) in known]
    score(f"this scan: {len(rows)} findings", labelled)
    new = [key(r) for r in rows if key(r) not in known]
    print(f"\nwithout a label: {len(new)}", *new, sep="\n  ")
    return 1 if new else 0


if __name__ == "__main__":
    raise SystemExit(main())
