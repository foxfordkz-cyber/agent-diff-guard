"""Scan the releases in releases.json and score the labelled findings.

Usage: python evals/releases/scan_releases.py --cache /tmp/adg-releases [--save findings.json]

For each release it fetches the two recorded commits from GitHub (only Python files and manifests are written
to disk), makes the diff between them and scans it, as `adg scan --base` would. Nothing of the scanned
projects is installed or run. Then it prints the findings per rule and compares them with labels.json.
`--save` also writes the sample to label: all findings, or 150 drawn with a fixed seed if there are more.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import warnings
from collections import Counter
from pathlib import Path
from typing import Any

from agent_diff_guard.engine import DirSource, scan

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "real"))
from run import ratio  # noqa: E402 - evals/real/run.py: the same interval for every evaluation

SEED = 20261224
SAMPLE = 150
# What project.py reads, and the Python files.
PATTERNS = [
    *("*.py", "pyproject.toml", "setup.cfg", "tox.ini", "Pipfile", "uv.lock", "poetry.lock", "pdm.lock"),
    *("environment.yml", "environment.yaml", "*requirements*.txt", "*requirements*.in", "*constraints*.txt"),
    *("requirements/**/*.txt", "requirements/**/*.in"),
]
Row = dict[str, Any]


def git(repo: Path, *args: str) -> str:
    # The attributes of a scanned repository can name a filter; Git LFS is the one a user may have configured.
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    done = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)
    return done.stdout.decode("utf-8", errors="replace")


def checkout(cache: Path, entry: Row) -> Path:
    repo = cache / entry["repo"].replace("/", "__")
    if (repo / ".git" / "adg-complete").exists():
        return repo
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "--quiet")
    for option in ("core.autocrlf=false", "core.longpaths=true", "core.symlinks=false", f"core.hooksPath={os.devnull}"):
        git(repo, "config", *option.split("=", 1))
    git(repo, "config", "remote.origin.url", f"https://github.com/{entry['repo']}.git")
    git(repo, "config", "remote.origin.promisor", "true")
    git(repo, "config", "remote.origin.partialclonefilter", "blob:none")
    shas = [entry["base_sha"], entry["head_sha"]]
    git(repo, "fetch", "--quiet", "--depth=1", "--filter=blob:none", "origin", *shas)
    git(repo, "sparse-checkout", "set", "--no-cone", *PATTERNS)
    git(repo, "checkout", "--quiet", "--force", "--detach", entry["head_sha"])
    (repo / ".git" / "adg-complete").touch()
    return repo


def python_diff(repo: Path, entry: Row, *options: str) -> str:
    """The options of agent_diff_guard.gitdiff; base_sha is the merge base already."""
    fixed = ["--text", "--no-color", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "-M"]
    prefixes = ["--src-prefix=a/", "--dst-prefix=b/"]
    spec = [entry["base_sha"], entry["head_sha"], "--", "**/*.py"]
    return git(repo, "--glob-pathspecs", "diff", *fixed, *prefixes, *options, *spec)


def python_lines_added(repo: Path, entry: Row) -> int:
    return sum(int(line.split("\t")[0]) for line in python_diff(repo, entry, "--numstat").splitlines())


def key(row: Row) -> tuple[str, str, str, int]:
    return row["repo"], row["rule_id"], row["path"], row["line"]


def score(title: str, rows: list[Row]) -> None:
    print(f"\n{title}")
    for rule in sorted({r["rule_id"] for r in rows}):
        of_rule = [r for r in rows if r["rule_id"] == rule]
        n = Counter(r["label"] for r in of_rule)
        print(f"  {rule}: real {n['real']}, harmless {n['harmless']}, wrong {n['wrong']}")
    gating = [r for r in rows if r["severity"] in ("high", "critical")]
    print(ratio("  not wrong", sum(r["label"] != "wrong" for r in rows), len(rows)))
    print(ratio("  real", sum(r["label"] == "real" for r in rows), len(rows)))
    print(ratio("  not wrong, high or critical", sum(r["label"] != "wrong" for r in gating), len(gating)))


def main() -> int:
    warnings.simplefilter("ignore")  # SyntaxWarnings about the scanned code
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--save", type=Path, help="write the findings to label here")
    args = ap.parse_args()
    rows: list[Row] = []
    lines = 0
    for entry in json.loads((HERE / "releases.json").read_text(encoding="utf-8")):
        repo = checkout(args.cache, entry)
        report = scan(python_diff(repo, entry), DirSource(repo))
        found = [
            {
                "repo": entry["repo"],
                "rule_id": f.rule_id.value,
                "path": f.location.path,
                "line": f.location.start_line,
                "severity": f.severity.value,
                "message": f.message,
            }
            for f in report.findings
        ]
        rows += found
        lines += entry["py_lines_added"]
        skipped = [f"{p.path}: {p.message}" for p in report.parse_issues]
        print(f"{entry['repo']:45} {entry['py_lines_added']:6} lines, {len(found):4} findings", flush=True)
        for issue in skipped:
            print("    parse issue:", issue)
    print(f"\n{lines:,} added lines of Python, {len(rows)} findings")
    gating = Counter(r["rule_id"] for r in rows if r["severity"] in ("high", "critical"))
    for rule, n in sorted(Counter(r["rule_id"] for r in rows).items()):
        print(f"  {rule}: {n}, {gating[rule]} at high or critical")
    rows.sort(key=key)
    if args.save:
        chosen = rows
        if len(rows) > SAMPLE:
            chosen = sorted(random.Random(SEED).sample(rows, SAMPLE), key=key)  # noqa: S311 - a repeatable draw
        args.save.write_text(json.dumps(chosen, indent=1) + "\n", encoding="utf-8", newline="\n")

    labels: list[Row] = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))["findings"]
    current = {key(r) for r in rows}
    score(f"as labelled: {len(labels)} findings", labels)
    kept = [r for r in labels if key(r) in current]
    score(f"still reported: {len(kept)} of them", kept)
    new = current - {key(r) for r in labels}
    print(f"\nreported now and not labelled: {len(new)}", *sorted(new), sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
