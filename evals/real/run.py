"""Re-run adg on the real-world sample and score it against the hand labels.

Usage: python evals/real/run.py --cache /tmp/adg-real [--adg adg] [--save-results results.json]

For each PR in prs.json it clones the repository (blobless), fetches the recorded head commit,
runs `adg scan --base <base_sha>` in a worktree at that commit and compares the findings with
labels.json. Needs network access to github.com and a few hundred MB of disk. With --save-results it
also writes every scan's findings and parse issues to one JSON file, which `report.py --results`
can re-score offline.
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import subprocess
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def has_commit(repo: Path, sha: str) -> bool:
    probe = subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True)
    return probe.returncode == 0


def checkout(cache: Path, pr: dict[str, Any]) -> Path:
    repo = cache / "clones" / pr["repo"].replace("/", "__")
    if not repo.exists():
        url = f"https://github.com/{pr['repo']}.git"
        subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", url, str(repo)], check=True)
    for sha in (pr["base_sha"], pr["head_sha"]):
        if not has_commit(repo, sha):
            git(repo, "fetch", "--quiet", "origin", f"+refs/pull/{pr['number']}/head:refs/pr/{pr['number']}")
        if not has_commit(repo, sha):
            git(repo, "fetch", "--quiet", "origin", sha)
    wt = cache / "worktrees" / f"{pr['repo'].replace('/', '__')}__{pr['number']}"
    if not wt.exists():
        git(repo, "worktree", "add", "--quiet", "--detach", str(wt), pr["head_sha"])
    return wt


def scan(adg: str, wt: Path, base: str) -> dict[str, Any]:
    out = subprocess.run(
        [adg, "scan", "--base", base, "--root", str(wt), "--format", "json"],
        cwd=wt,
        capture_output=True,
        text=True,
    )
    report: dict[str, Any] = json.loads(out.stdout)
    return report


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


def ratio(name: str, k: int, n: int) -> str:
    if n == 0:
        return f"{name}: undefined (0 / 0)"
    lo, hi = wilson(k, n)
    return f"{name}: {k} / {n} = {k / n:.2f} (95% Wilson interval {lo:.2f} to {hi:.2f})"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--adg", default="adg")
    ap.add_argument("--save-results", type=Path, help="write the raw scan results here (adg-real-results/1)")
    args = ap.parse_args()
    prs: list[dict[str, Any]] = json.loads((HERE / "prs.json").read_text())
    labels: dict[str, Any] = json.loads((HERE / "labels.json").read_text())["items"]

    found = tp = missed_certain = missed_all = 0
    unexpected: list[str] = []
    saved: dict[str, Any] = {}
    for pr in prs:
        report = scan(args.adg, checkout(args.cache, pr), pr["base_sha"])
        saved[pr["id"]] = {"findings": report["findings"], "parse_issues": report["parse_issues"]}
        got = {(f["rule_id"], f["location"]["path"], f["location"]["start_line"]) for f in report["findings"]}
        lab = labels[pr["id"]]
        known = {(f["rule_id"], f["path"], f["line"]): f for f in lab["adg_findings"]}
        unexpected += [f"{pr['id']} {g}" for g in sorted(got - known.keys())]
        unexpected += [f"{pr['id']} labelled but not reported: {k}" for k in sorted(known.keys() - got)]
        found += len(got)
        tp += sum(1 for k in got & known.keys() if known[k]["matches_rule_pattern"])
        for m in lab["missed"]:
            missed_all += len(m["lines"])
            missed_certain += len(m["lines"]) if m["certain"] else 0
        issues = len(report["parse_issues"])
        print(f"{pr['id']:45} findings {len(got)}  parse issues {issues}")

    if args.save_results is not None:
        version = subprocess.run([args.adg, "--version"], capture_output=True, text=True).stdout.strip()
        scanner = {"adg": args.adg, "adg_version": version or None, "python": platform.python_version()}
        doc = {"format": "adg-real-results/1", "scanner": scanner, "results": saved}
        args.save_results.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print()
    print(ratio("precision", tp, found))
    print(ratio("recall, certain misses only", tp, tp + missed_certain))
    print(ratio("recall, counting uncertain misses", tp, tp + missed_all))
    if unexpected:
        print("\nfindings that differ from labels.json (label them before reading the numbers above):")
        print("\n".join(unexpected))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
