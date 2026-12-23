"""Scan published packages as if one pull request had added each of them, and score the labelled sample.

Usage: python evals/corpus/run.py --cache /tmp/adg-corpus [--set development|first_check|held_out] [--sample N]

Three sets of packages. The rules were first tuned on `development`, then a labelled sample of
`first_check` showed what that had missed and they were corrected again, and `held_out` (the default)
measured the result. The last two were chosen before anyone saw a finding in them. The sdists are
checked against the SHA-256 in packages.json, and only their Python files and manifests are unpacked:
nothing is installed or run. Prints findings per rule, then the hand-labelled sample of the set
(labels.json) twice: as it was labelled, and the part the current code still reports. `--sample N`
prints N random findings per rule to label instead. Takes one to three minutes on four cores.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import sys
import tarfile
import urllib.request
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any

from agent_diff_guard.engine import DirSource, scan

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "real"))
from run import ratio  # noqa: E402 - evals/real/run.py: the same interval for both evaluations

SEED = 20261222
FILES_PER_SCAN = 60
MANIFESTS = {"pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "Pipfile", "uv.lock", "poetry.lock", "pdm.lock"}
Row = dict[str, Any]


def fetch(cache: Path, pkg: dict[str, str]) -> Path:
    dest = cache / f"{pkg['name']}-{pkg['version']}"
    if (dest / ".complete").exists():
        return dest
    with urllib.request.urlopen(pkg["url"], timeout=120) as response:  # noqa: S310 - https URLs from packages.json
        data = response.read()
    if hashlib.sha256(data).hexdigest() != pkg["sha256"]:
        raise ValueError(f"{pkg['url']}: SHA-256 does not match packages.json")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            if not member.isfile() or path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
                continue
            wanted = path.suffix == ".py" or path.name in MANIFESTS
            wanted |= path.suffix in (".txt", ".in") and "require" in member.name.lower()
            if wanted and member.size < 2_000_000 and (stream := tar.extractfile(member)) is not None:
                target = dest.joinpath(*path.parts[1:])
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(stream.read())
    (dest / ".complete").touch()
    return dest


def added_files_diff(root: Path, files: list[str]) -> tuple[str, int]:
    out, total = [], 0
    for rel in files:
        lines = (root / rel).read_bytes().decode("utf-8", errors="replace").removesuffix("\n").split("\n")
        if lines == [""]:
            continue
        total += len(lines)
        out += [f"diff --git a/{rel} b/{rel}", "new file mode 100644", "--- /dev/null", f"+++ b/{rel}"]
        out += [f"@@ -0,0 +1,{len(lines)} @@", *(f"+{line}" for line in lines)]
    return "\n".join(out) + "\n", total


def scan_files(root: Path, files: list[str]) -> tuple[int, list[Row], list[str]]:
    warnings.simplefilter("ignore")  # SyntaxWarnings about the scanned code
    diff, total = added_files_diff(root, files)
    report = scan(diff, DirSource(root))
    rows = [
        {
            "package": root.name,
            "rule_id": f.rule_id.value,
            "path": f.location.path,
            "line": f.location.start_line,
            "severity": f.severity.value,
            "message": f.message,
        }
        for f in report.findings
    ]
    return total, rows, [f"{root.name}/{p.path}: {p.message}" for p in report.parse_issues]


def key(row: Row) -> tuple[str, str, str, int]:
    return row["package"], row["rule_id"], row["path"], row["line"]


def sample(rows: list[Row], per_rule: int) -> list[Row]:
    rng = random.Random(SEED)  # noqa: S311 - a reproducible sample, not cryptography
    out: list[Row] = []
    for rule in sorted({r["rule_id"] for r in rows}):
        found = sorted((r for r in rows if r["rule_id"] == rule), key=key)
        out += rng.sample(found, min(per_rule, len(found)))
    return out


def print_labels(title: str, labels: list[Row]) -> None:
    judged = [r for r in labels if r["correct"] is not None]
    if not judged:
        return
    print(f"\n{title}: {len(labels)} findings, {len(labels) - len(judged)} that the sdist is not enough to judge")
    for rule in sorted({r["rule_id"] for r in judged}):
        of_rule = [r for r in judged if r["rule_id"] == rule]
        print(ratio(f"  {rule} correct", sum(r["correct"] for r in of_rule), len(of_rule)))
    gating = [r for r in judged if r["severity"] in ("high", "critical")]
    print(ratio("  all correct", sum(r["correct"] for r in judged), len(judged)))
    print(ratio("  high or critical, correct", sum(r["correct"] for r in gating), len(gating)))
    print(ratio("  worth changing in review", sum(r["worth_changing"] for r in judged), len(judged)))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--set", choices=["development", "first_check", "held_out"], default="held_out", dest="split")
    ap.add_argument("--sample", type=int, metavar="N", help="print N random findings per rule as JSON and stop")
    args = ap.parse_args()
    packages: list[dict[str, str]] = json.loads((HERE / "packages.json").read_text(encoding="utf-8"))[args.split]
    with ThreadPoolExecutor(8) as pool:
        roots = list(pool.map(lambda p: fetch(args.cache, p), packages))
    jobs: list[tuple[Path, list[str]]] = []
    for root in roots:
        files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py"))
        jobs += [(root, files[i : i + FILES_PER_SCAN]) for i in range(0, len(files), FILES_PER_SCAN)]
    with ProcessPoolExecutor(os.cpu_count()) as processes:
        results = list(processes.map(scan_files, *zip(*jobs, strict=True)))
    lines = sum(total for total, _, _ in results)
    rows = [r for _, found, _ in results for r in found]
    if args.sample:
        print(json.dumps(sample(rows, args.sample), indent=2))
        return 0

    print(f"{len(packages)} packages, {lines:,} lines of Python, {len(rows)} findings\n")
    print("| Rule | Findings | At or above high | Per 10,000 lines |\n|---|---|---|---|")
    gating = Counter(r["rule_id"] for r in rows if r["severity"] in ("high", "critical"))
    for rule, n in sorted(Counter(r["rule_id"] for r in rows).items()):
        print(f"| {rule} | {n} | {gating[rule]} | {n / lines * 10_000:.2f} |")
    print(f"| **all** | {len(rows)} | {gating.total()} | {len(rows) / lines * 10_000:.2f} |\n")
    for issue in (i for _, _, issues in results for i in issues):
        print("not analysed:", issue)

    labels: list[Row] = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))["findings"].get(args.split, [])
    current = {key(r) for r in rows}
    print_labels("as labelled", labels)
    print_labels("still reported", [r for r in labels if key(r) in current])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
