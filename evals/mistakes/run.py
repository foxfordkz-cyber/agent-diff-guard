"""Scan the 25 mistakes of mistakes.toml, each as a pull request of its own, and list which are found.

Usage: python evals/mistakes/run.py

A mistake is found when its rule (or, for a few kinds, one of its rules) reports the marked statement. Findings
elsewhere in the same change are listed too, because each of them is a possible false alarm.
"""

from __future__ import annotations

import ast
import difflib
import sys
import tomllib
from pathlib import Path
from typing import Any

from agent_diff_guard.engine import MemorySource, scan

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from real.run import ratio  # noqa: E402 - the same interval for every evaluation

MARK = "  # <- mistake"
RULES = {
    "swallowed-exception": "ADG001",
    "blocking-in-async": "ADG002",
    "undeclared-import": "ADG003",
    "sql-injection": "ADG004",
    "ssrf": "ADG005",
    "hardcoded-secret": "ADG006",
    "query-in-loop": "ADG007",
    "unbounded-external-call": "ADG008",
    "shared-mutable-state": "ADG009",
    "unsafe-deserialization-or-eval": "ADG010",
    "dead-or-shadowed-code": "ADG011",
    "prompt-injection": "ADG012",
}
Hit = tuple[str, int, str]  # rule, line, severity


def marked_lines(text: str) -> range:
    """The lines of the smallest statement or `except` clause that starts at the mark or holds it."""
    line = next(n for n, content in enumerate(text.splitlines(), start=1) if MARK.strip() in content)
    nodes = [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.stmt | ast.ExceptHandler)]
    spans = [range(n.lineno, (n.end_lineno or n.lineno) + 1) for n in nodes]
    starting = [s for s in spans if s.start == line]
    return min(starting or [s for s in spans if line in s], key=len)


def check(mistake: dict[str, Any]) -> tuple[bool, list[Hit]]:
    """(found, findings that are not about the marked statement)"""
    path, after = mistake["path"], mistake["after"].lstrip("\n")
    before = mistake.get("before", "").lstrip("\n")
    lines = marked_lines(after)
    after = after.replace(MARK, "")
    old = f"a/{path}" if before else "/dev/null"
    diff = "".join(
        difflib.unified_diff(before.splitlines(True), after.splitlines(True), fromfile=old, tofile=f"b/{path}")
    )
    dependencies = ", ".join(f'"{name}"' for name in mistake["requires"])
    manifest = f'[project]\nname = "sample-project"\nversion = "1"\ndependencies = [{dependencies}]\n'
    report = scan(diff, MemorySource({path: after, "pyproject.toml": manifest}))
    if report.parse_issues:
        raise ValueError(f"{mistake['id']}: {report.parse_issues}")
    hits = [(f.rule_id.value, f.location.start_line, f.severity.value) for f in report.findings]
    # a decorated or nested statement is reported on a line inside it, a loop on its first line
    found = [h for h in hits if h[0] == RULES[mistake["kind"]] and h[1] in lines]
    return bool(found), [h for h in hits if h not in found]


def main() -> int:
    mistakes = tomllib.loads((HERE / "mistakes.toml").read_text(encoding="utf-8"))["mistake"]
    found = {}
    for mistake in mistakes:
        found[mistake["id"]], others = check(mistake)
        print(f"{'found ' if found[mistake['id']] else 'MISSED'} {RULES[mistake['kind']]} {mistake['id']}")
        for rule, line, severity in others:
            print(f"       also reported: {rule} {severity} on line {line}")
    print()
    for group in dict.fromkeys(m["group"] for m in mistakes):
        ids = [m["id"] for m in mistakes if m["group"] == group]
        print(f"{group:13} {sum(found[i] for i in ids)} of {len(ids)}")
    print(ratio("found", sum(found.values()), len(found)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
