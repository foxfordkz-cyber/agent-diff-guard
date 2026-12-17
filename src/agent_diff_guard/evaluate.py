"""`adg eval`: run the engine on every case of evals/dataset.json and score it.

Matching is exact and one-to-one: a reported finding is a true positive if an unmatched expected
finding has the same rule_id, path and line. Expected findings for rules that are not built yet
are left out of the score (and counted separately), so they are not hidden as false negatives
nor reported as recall.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.models import RuleId

BUILT = {r.value for r in RuleId}


@dataclass
class CaseResult:
    case_id: str
    kind: str
    false_positives: list[tuple[str, str, int]] = field(default_factory=list)
    false_negatives: list[tuple[str, str, int]] = field(default_factory=list)
    parse_issues_ok: bool = True


@dataclass
class EvalResult:
    tp: Counter[str] = field(default_factory=Counter)
    fp: Counter[str] = field(default_factory=Counter)
    fn: Counter[str] = field(default_factory=Counter)
    not_built: Counter[str] = field(default_factory=Counter)
    cases: list[CaseResult] = field(default_factory=list)

    def clean_cases(self) -> list[CaseResult]:
        """Cases with no labelled finding at all (hard negatives, clean and deletion-only PRs)."""
        return [c for c in self.cases if c.kind in ("hard_negative", "clean")]


def run(dataset_path: Path) -> EvalResult:
    data: dict[str, Any] = json.loads(dataset_path.read_text(encoding="utf-8"))
    result = EvalResult()
    for case in data["cases"]:
        report = scan(case["diff"], MemorySource(case["files"]))
        got = Counter((f.rule_id.value, f.location.path, f.location.start_line) for f in report.findings)
        cr = CaseResult(case["id"], case["kind"])
        for exp in case["expected"]:
            key = (exp["rule_id"], exp["path"], exp["line"])
            if key[0] not in BUILT:
                result.not_built[key[0]] += 1
            elif got[key] > 0:
                got[key] -= 1
                result.tp[key[0]] += 1
            else:
                result.fn[key[0]] += 1
                cr.false_negatives.append(key)
        for key, count in got.items():
            result.fp[key[0]] += count
            cr.false_positives += [key] * count
        cr.parse_issues_ok = sorted(p.path for p in report.parse_issues) == sorted(case["expected_parse_issues"])
        result.cases.append(cr)
    return result


def _ratio(num: int, den: int) -> str:
    return f"{num / den:.2f}" if den else "n/a"


def render_table(r: EvalResult) -> str:
    rows = ["| Rule | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    for rule in sorted(BUILT):
        tp, fp, fn = r.tp[rule], r.fp[rule], r.fn[rule]
        rows.append(f"| {rule} | {tp} | {fp} | {fn} | {_ratio(tp, tp + fp)} | {_ratio(tp, tp + fn)} |")
    tp, fp, fn = sum(r.tp.values()), sum(r.fp.values()), sum(r.fn.values())
    rows.append(f"| **all {len(BUILT)}** | {tp} | {fp} | {fn} | {_ratio(tp, tp + fp)} | {_ratio(tp, tp + fn)} |")
    clean = r.clean_cases()
    flagged = sum(1 for c in clean if c.false_positives)
    lines = [
        *rows,
        "",
        f"Clean / hard-negative cases with any finding: {flagged}/{len(clean)}",
        f"Cases whose parse issues match the label: {sum(c.parse_issues_ok for c in r.cases)}/{len(r.cases)}",
        "Labelled findings for rules not built yet (excluded): "
        + (", ".join(f"{k} {v}" for k, v in sorted(r.not_built.items())) or "none"),
    ]
    for c in r.cases:
        for key in c.false_positives:
            lines.append(f"  FP {c.case_id}: {key[0]} {key[1]}:{key[2]}")
        for key in c.false_negatives:
            lines.append(f"  FN {c.case_id}: {key[0]} {key[1]}:{key[2]}")
    return "\n".join(lines)
