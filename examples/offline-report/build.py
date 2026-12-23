"""Scan every case with the adg command line and write reports/*.json and report.html.

python examples/offline-report/build.py           # rebuild
python examples/offline-report/build.py --check   # exit 1 if a committed file is out of date
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from render import Case, Json, ReportError, after_lines, load_report, parse_diff, render

HERE = Path(__file__).resolve().parent
TIMEOUT = 60


def make_after(case_dir: Path, target: Path) -> None:
    """Copy before/ to `target` and let git apply the diff there."""
    shutil.copytree(case_dir / "before", target)
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(target.parent)}  # ignore a repository above
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "-c", "core.autocrlf=false", "apply", str(case_dir / "change.diff")],  # noqa: S607
        cwd=target,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
    )
    if proc.returncode:
        raise ReportError(f"{case_dir.name}: git apply failed: {proc.stderr.strip()}")


def run_adg(diff: Path, root: Path, out: Path) -> str:
    """The JSON of `adg scan`, run as a separate process with this interpreter."""
    argv = ["scan", "--diff", str(diff), "--root", str(root), "--format", "json", "--output", str(out)]
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "agent_diff_guard.cli", *argv],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
    )
    if proc.returncode not in (0, 1):
        raise ReportError(f"adg exited with {proc.returncode}: {proc.stderr.strip()}")
    raw = out.read_text(encoding="utf-8")
    gate = load_report(raw)["gate"]
    if (gate == "fail") != (proc.returncode == 1):
        raise ReportError(f"adg exited with {proc.returncode} but the JSON says gate={gate}")
    return raw


def load_case(meta: Json, case_dir: Path) -> Case:
    before_dir = case_dir / "before"
    before = {
        p.relative_to(before_dir).as_posix(): p.read_bytes().decode() for p in before_dir.rglob("*") if p.is_file()
    }
    files = parse_diff((case_dir / "change.diff").read_bytes().decode(), before)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "after"
        make_after(case_dir, root)
        for view in files:
            target = root / view.path
            applied = target.read_bytes().decode() if target.exists() else ""
            if "\n".join(after_lines(view)) != applied.removesuffix("\n"):
                raise ReportError(f"{case_dir.name}: {view.path} on the page differs from what git apply wrote")
        raw = run_adg(case_dir / "change.diff", root, Path(tmp) / "report.json")
    report = load_report(raw)
    found = sorted([f["rule_id"], f["location"]["path"], f["location"]["start_line"]] for f in report["findings"])
    want, gate = meta["expect"], report["gate"]
    if found != sorted(want["findings"]) or gate != want["gate"]:
        raise ReportError(f"{case_dir.name}: cases.json expects {want}, adg reported gate={gate} {found}")
    return Case(meta["id"], meta["title"], meta["summary"], files, report, raw)


def build(here: Path = HERE) -> dict[Path, str]:
    """Every generated file and its content. Nothing is written."""
    config = json.loads((here / "cases.json").read_text(encoding="utf-8"))
    cases = []
    for meta in config["cases"]:
        if not re.fullmatch(r"[a-z][a-z0-9-]*", meta["id"]):
            raise ReportError(f"case id {meta['id']!r}: use lower-case letters, digits and hyphens")
        cases.append(load_case(meta, here / "cases" / meta["id"]))
    outputs = {here / "reports" / f"{c.id}.json": c.raw_json for c in cases}
    outputs[here / "report.html"] = render(config["title"], config["intro"], tuple(cases))
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="write nothing; fail if a committed file is out of date")
    args = parser.parse_args(argv)
    try:
        outputs = build()
    except (ReportError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"build: {exc}", file=sys.stderr)
        return 1
    if args.check:
        stale = [p for p, text in outputs.items() if not p.is_file() or p.read_bytes().decode() != text]
        for p in stale:
            print(f"build: {p.relative_to(HERE).as_posix()} is out of date; run build.py", file=sys.stderr)
        unused = sorted(set((HERE / "reports").glob("*.json")) - outputs.keys())
        for p in unused:
            print(f"build: {p.relative_to(HERE).as_posix()} belongs to no case; delete it", file=sys.stderr)
        return 1 if stale or unused else 0
    for p, text in outputs.items():
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(text.encode())
        print(f"wrote {p.relative_to(HERE).as_posix()} ({len(text.encode())} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
