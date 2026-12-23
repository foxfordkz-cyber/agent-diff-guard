"""Rebuild the real-world evaluation report from committed data, offline.

Usage:
    python evals/real/report.py                      # short readable report
    python evals/real/report.py --format json        # deterministic JSON
    python evals/real/report.py --check              # exit 0 only if it matches published.json
    python evals/real/report.py --results saved.json # also score a saved scanner run

This script never runs the scanner and never touches the network. By default it reads only
prs.json and labels.json, so it recomputes the statistics of the annotations: the findings it
scores are the ones the labeller recorded in labels.json from the scan described in README.md.
With --results it also reads a file written by `run.py --save-results`, checks that the saved
findings agree with the labels and scores the saved findings. Neither mode is a fresh scan.

Exit codes: 0 success; 1 invalid prs.json/labels.json/results, or (--check) a published number that
differs; 2 prs.json, labels.json or results unreadable or not JSON; 3 (--check only) published.json
missing, not JSON or not a complete, well-typed snapshot. Without --check a broken published.json is
shown in the report and does not change the exit code; a missing one gives no comparison.

Methodology (fixed before the comparison with published.json was run; see METHODOLOGY below):

- Unit of counting: one (rule_id, path, line) occurrence. A finding is one reported occurrence;
  a miss is one line listed under `missed`.
- TP = findings with matches_rule_pattern true. FP = findings with matches_rule_pattern false.
- FN certain = missed lines with certain true. FN uncertain = missed lines with certain false.
- precision = TP / (TP + FP)
- recall, scenario A ("certain misses only") = TP / (TP + FN certain): uncertain misses are
  treated as not real occurrences.
- recall, scenario B ("counting uncertain misses") = TP / (TP + FN certain + FN uncertain):
  every uncertain miss is treated as a real occurrence.
- 95% interval: Wilson score interval for a binomial proportion, z = 1.96, no continuity
  correction, clipped to [0, 1]. It treats occurrences as independent, which they are not
  (several can come from one file), so it understates the uncertainty.
- A ratio with denominator 0 is undefined: value and interval are null, never 0 or 1.
- reviewer_would_ask_for_change is tallied but not scored.
- A rule is "exercised" when it has at least one TP, FP or miss of either kind.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

REPORT_FORMAT = "adg-real-report/1"
RESULTS_FORMAT = "adg-real-results/1"
Z_95 = 1.96
DECIMALS = 6

METHODOLOGY: dict[str, Any] = {
    "unit": "one (rule_id, path, line) occurrence; each missed line is one occurrence",
    "tp": "findings with matches_rule_pattern = true",
    "fp": "findings with matches_rule_pattern = false",
    "fn_certain": "missed lines with certain = true",
    "fn_uncertain": "missed lines with certain = false",
    "precision": "TP / (TP + FP)",
    "recall_certain": "TP / (TP + FN_certain); scenario A: uncertain misses are not real occurrences",
    "recall_with_uncertain": "TP / (TP + FN_certain + FN_uncertain); scenario B: every uncertain miss is real",
    "interval": (
        "95% Wilson score interval, z = 1.96, no continuity correction, clipped to [0, 1]; "
        "assumes independent occurrences, which understates uncertainty for clustered ones"
    ),
    "zero_denominator": "value and interval are null (undefined)",
    "rounding": f"JSON values rounded to {DECIMALS} decimals; text shows 2",
    "not_scored": "reviewer_would_ask_for_change",
    "exercised_rule": "at least one TP, FP or missed line for the rule",
}

RULE_ID = re.compile(r"^ADG\d{3}$")
PR_URL = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/pull/(\d+)")


EXIT_OK, EXIT_INVALID, EXIT_UNREADABLE, EXIT_SNAPSHOT = 0, 1, 2, 3

# The complete published snapshot: every key is required and no other key is allowed.
PUBLISHED_TOP = ("counts", "ratios", "source")
PUBLISHED_COUNTS = ("findings", "fn_uncertain", "prs", "py_lines_added", "rules_exercised", "rules_known")
PUBLISHED_RATIOS = ("precision", "recall_certain", "recall_with_uncertain")
PUBLISHED_RATIO_FIELDS = ("ci95_2dp", "denominator", "numerator", "value_2dp")


class InputError(Exception):
    """An input file is missing or is not JSON at all; nothing can be reported."""


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name} is not allowed")


# ---------------------------------------------------------------- loading


def _no_duplicate_keys(where: str, problems: list[dict[str, str]]) -> Any:
    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                problems.append(_problem("duplicate_key", f"{where}: key {k!r} appears more than once"))
            out[k] = v
        return out

    return hook


def load_json(path: Path, problems: list[dict[str, str]]) -> tuple[Any, str]:
    """Parse JSON, recording duplicate object keys, and return it with a line-ending-neutral sha256."""
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise InputError(f"cannot read {path}: {e.strerror}") from e
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys(path.name, problems),
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError) as e:
        raise InputError(f"{path} is not valid UTF-8 JSON: {e}") from e
    digest = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    return data, digest


def known_rules(rules_dir: Path) -> list[str]:
    return sorted(p.stem for p in rules_dir.glob("ADG*.md") if RULE_ID.match(p.stem))


# ---------------------------------------------------------------- statistics


def wilson(k: int, n: int, z: float = Z_95) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


def ratio(k: int, n: int) -> dict[str, Any]:
    interval = wilson(k, n)
    return {
        "numerator": k,
        "denominator": n,
        "value": None if n == 0 else round(k / n, DECIMALS),
        "ci95": None if interval is None else [round(interval[0], DECIMALS), round(interval[1], DECIMALS)],
        "defined": n != 0,
    }


def counts(tp: int, fp: int, fn_c: int, fn_u: int) -> dict[str, Any]:
    return {
        "tp": tp,
        "fp": fp,
        "fn_certain": fn_c,
        "fn_uncertain": fn_u,
        "precision": ratio(tp, tp + fp),
        "recall_certain": ratio(tp, tp + fn_c),
        "recall_with_uncertain": ratio(tp, tp + fn_c + fn_u),
    }


# ---------------------------------------------------------------- validation


def _problem(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_prs(prs: Any, problems: list[dict[str, str]]) -> list[dict[str, Any]]:
    if not isinstance(prs, list):
        problems.append(_problem("bad_type", "prs.json: expected a list of PRs"))
        return []
    good: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, pr in enumerate(prs):
        where = f"prs.json[{i}]"
        if not isinstance(pr, dict) or not isinstance(pr.get("id"), str):
            problems.append(_problem("bad_type", f"{where}: expected an object with a string id"))
            continue
        pid = pr["id"]
        if pid in seen:
            problems.append(_problem("duplicate_pr", f"{where}: PR {pid} is listed more than once"))
            continue
        seen.add(pid)
        repo, number = pr.get("repo"), pr.get("number")
        if not isinstance(repo, str) or not _is_int(number) or pid != f"{repo}#{number}":
            problems.append(_problem("bad_reference", f"{where}: id {pid!r} does not match repo#number"))
        elif pr.get("url") != f"https://github.com/{repo}/pull/{number}":
            problems.append(_problem("bad_reference", f"{where}: url does not match {pid}"))
        lines: Any = pr.get("py_lines_added")
        if not _is_int(lines) or lines < 0:
            problems.append(_problem("bad_value", f"{where}: py_lines_added must be a non-negative integer"))
        good.append(pr)
    return good


def _check_location(where: str, rec: dict[str, Any], rules: list[str], problems: list[dict[str, str]]) -> bool:
    ok = True
    if rec.get("rule_id") not in rules:
        problems.append(_problem("unknown_rule", f"{where}: rule_id {rec.get('rule_id')!r} has no page in docs/rules"))
        ok = False
    path = rec.get("path")
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        problems.append(_problem("bad_value", f"{where}: path must be a non-empty relative POSIX path"))
        ok = False
    return ok


def validate_labels(
    labels: Any, pr_ids: list[str], rules: list[str], problems: list[dict[str, str]]
) -> dict[str, dict[str, Any]]:
    """Return per-PR label items reduced to sets of occurrences; record every problem found."""
    if not isinstance(labels, dict) or not isinstance(labels.get("items"), dict):
        problems.append(_problem("bad_type", "labels.json: expected an object with an 'items' object"))
        return {}
    items: dict[str, Any] = labels["items"]
    for pid in pr_ids:
        if pid not in items:
            problems.append(_problem("missing_label", f"labels.json: no entry for PR {pid}"))
    for pid in sorted(set(items) - set(pr_ids)):
        problems.append(_problem("unknown_reference", f"labels.json: entry {pid} is not a PR in prs.json"))

    out: dict[str, dict[str, Any]] = {}
    for pid in pr_ids:
        item = items.get(pid)
        if item is None:
            continue
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("adg_findings"), list)
            or not isinstance(item.get("missed"), list)
        ):
            problems.append(_problem("bad_type", f"labels.json {pid}: needs 'adg_findings' and 'missed' lists"))
            continue
        findings: dict[tuple[str, str, int], dict[str, Any]] = {}
        for j, f in enumerate(item["adg_findings"]):
            where = f"labels.json {pid} adg_findings[{j}]"
            if not isinstance(f, dict):
                problems.append(_problem("bad_type", f"{where}: expected an object"))
                continue
            ok = _check_location(where, f, rules, problems)
            if not _is_int(f.get("line")) or f["line"] < 1:
                problems.append(_problem("bad_value", f"{where}: line must be a positive integer"))
                ok = False
            if not isinstance(f.get("matches_rule_pattern"), bool):
                problems.append(_problem("bad_value", f"{where}: matches_rule_pattern must be true or false"))
                ok = False
            reviewer = f.get("reviewer_would_ask_for_change", "uncertain")
            if not (isinstance(reviewer, bool) or reviewer == "uncertain"):
                problems.append(
                    _problem("bad_value", f"{where}: reviewer_would_ask_for_change must be true, false or 'uncertain'")
                )
                ok = False
            if not ok:
                continue
            key = (f["rule_id"], f["path"], f["line"])
            if key in findings:
                problems.append(_problem("duplicate_record", f"{where}: finding {_fmt(key)} is listed twice"))
                continue
            findings[key] = f
        missed: dict[tuple[str, str, int], bool] = {}
        for j, m in enumerate(item["missed"]):
            where = f"labels.json {pid} missed[{j}]"
            if not isinstance(m, dict):
                problems.append(_problem("bad_type", f"{where}: expected an object"))
                continue
            ok = _check_location(where, m, rules, problems)
            if not isinstance(m.get("certain"), bool):
                problems.append(_problem("bad_value", f"{where}: certain must be true or false"))
                ok = False
            lines: Any = m.get("lines")
            if not isinstance(lines, list) or not lines or not all(_is_int(n) and n >= 1 for n in lines):
                problems.append(_problem("bad_value", f"{where}: lines must be a non-empty list of positive integers"))
                ok = False
            if not ok:
                continue
            for n in lines:
                key = (m["rule_id"], m["path"], n)
                if key in missed:
                    problems.append(_problem("duplicate_record", f"{where}: miss {_fmt(key)} is listed twice"))
                elif key in findings:
                    problems.append(
                        _problem("contradiction", f"{where}: {_fmt(key)} is both a reported finding and a miss")
                    )
                else:
                    missed[key] = m["certain"]
        out[pid] = {"findings": findings, "missed": missed}
    return out


def validate_results(
    results: Any, pr_ids: list[str], labelled: dict[str, dict[str, Any]], problems: list[dict[str, str]]
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Check a saved scanner run against prs.json and the labels. Return its provenance and per-PR data."""
    if not isinstance(results, dict) or results.get("format") != RESULTS_FORMAT:
        problems.append(_problem("bad_type", f"results: expected an object with format {RESULTS_FORMAT!r}"))
        return {}, {}
    per_pr = results.get("results")
    scanner = results.get("scanner")
    if not isinstance(per_pr, dict) or not isinstance(scanner, dict):
        problems.append(_problem("bad_type", "results: needs 'scanner' and 'results' objects"))
        return {}, {}
    for pid in pr_ids:
        if pid not in per_pr:
            problems.append(_problem("missing_result", f"results: no saved scan for PR {pid}"))
    for pid in sorted(set(per_pr) - set(pr_ids)):
        problems.append(_problem("unknown_reference", f"results: entry {pid} is not a PR in prs.json"))
    out: dict[str, dict[str, Any]] = {}
    for pid in pr_ids:
        rep = per_pr.get(pid)
        if rep is None:
            continue
        if not isinstance(rep, dict) or not isinstance(rep.get("findings"), list):
            problems.append(_problem("bad_type", f"results {pid}: needs a 'findings' list"))
            continue
        got: set[tuple[str, str, int]] = set()
        for j, f in enumerate(rep["findings"]):
            try:
                key = (f["rule_id"], f["location"]["path"], f["location"]["start_line"])
            except (KeyError, TypeError):
                problems.append(_problem("bad_type", f"results {pid} findings[{j}]: needs rule_id and location"))
                continue
            if key in got:
                problems.append(_problem("duplicate_record", f"results {pid}: finding {_fmt(key)} saved twice"))
            got.add(key)
        known = set(labelled.get(pid, {}).get("findings", {}))
        for key in sorted(got - known):
            problems.append(_problem("contradiction", f"results {pid}: {_fmt(key)} was reported but is not labelled"))
        for key in sorted(known - got):
            problems.append(_problem("contradiction", f"results {pid}: {_fmt(key)} is labelled but was not reported"))
        parse_issues = rep.get("parse_issues", [])
        out[pid] = {"parse_issues": len(parse_issues) if isinstance(parse_issues, list) else 0}
    return scanner, out


def readme_references(readme: str, pr_ids: list[str], problems: list[dict[str, str]]) -> None:
    """Every PR link in evals/real/README.md must name a PR of the sample."""
    known = set(pr_ids)
    for repo, number in sorted(set(PR_URL.findall(readme))):
        if f"{repo}#{number}" not in known:
            problems.append(
                _problem("unknown_reference", f"README.md links {repo}#{number}, which is not a PR in prs.json")
            )


def _fmt(key: tuple[str, str, int]) -> str:
    return f"{key[0]} {key[1]}:{key[2]}"


# ---------------------------------------------------------------- report


def build_report(
    prs_path: Path,
    labels_path: Path,
    rules_dir: Path,
    readme_path: Path | None = None,
    results_path: Path | None = None,
    published_path: Path | None = None,
) -> dict[str, Any]:
    problems: list[dict[str, str]] = []
    prs_raw, prs_sha = load_json(prs_path, problems)
    labels_raw, labels_sha = load_json(labels_path, problems)
    rules = known_rules(rules_dir)
    inputs: dict[str, Any] = {
        "prs.json": {"sha256": prs_sha},
        "labels.json": {"sha256": labels_sha},
        "rules": rules,
    }

    prs = validate_prs(prs_raw, problems)
    pr_ids = [p["id"] for p in prs]
    labelled = validate_labels(labels_raw, pr_ids, rules, problems)
    if readme_path is not None:
        readme_references(readme_path.read_text(encoding="utf-8"), pr_ids, problems)

    scanner: dict[str, Any] = {}
    saved: dict[str, dict[str, Any]] = {}
    if results_path is not None:
        results_raw, results_sha = load_json(results_path, problems)
        inputs["results"] = {"sha256": results_sha}
        scanner, saved = validate_results(results_raw, pr_ids, labelled, problems)

    mode = "saved_results" if results_path is not None else "annotations_only"
    notice = (
        "Recomputed offline from committed annotations (labels.json) and the saved scanner results given "
        "with --results. The scanner was not run; this is not a fresh scan."
        if mode == "saved_results"
        else "Recomputed offline from committed annotations only (prs.json, labels.json). No saved scanner "
        "results were given, so this recomputes the statistics of the annotations: the findings scored are "
        "the ones the labeller recorded. The scanner was not run; this is not a fresh scan."
    )

    report: dict[str, Any] = {
        "format": REPORT_FORMAT,
        "mode": mode,
        "notice": notice,
        "scanner_run_by_this_report": False,
        "methodology": METHODOLOGY,
        "inputs": inputs,
        "valid": not problems,
        "problems": sorted(problems, key=lambda p: (p["code"], p["message"])),
    }
    if mode == "saved_results":
        report["saved_scanner_provenance"] = scanner
    if problems:
        report["sample"] = None
        report["overall"] = None
        report["rules"] = None
        report["per_pr"] = None
        report["comparison_with_published"] = None
        return report

    rule_counts = {r: [0, 0, 0, 0] for r in rules}
    reviewer: Counter[str] = Counter()
    per_pr: list[dict[str, Any]] = []
    for pr in prs:
        lab = labelled[pr["id"]]
        tp = fp = fn_c = fn_u = 0
        for (rule, _, _), f in sorted(lab["findings"].items()):
            reviewer[json.dumps(f.get("reviewer_would_ask_for_change", "uncertain"))] += 1
            idx = 0 if f["matches_rule_pattern"] else 1
            rule_counts[rule][idx] += 1
            tp, fp = (tp + 1, fp) if idx == 0 else (tp, fp + 1)
        for (rule, _, _), certain in sorted(lab["missed"].items()):
            rule_counts[rule][2 if certain else 3] += 1
            fn_c, fn_u = (fn_c + 1, fn_u) if certain else (fn_c, fn_u + 1)
        row: dict[str, Any] = {
            "id": pr["id"],
            "agent": pr.get("agent"),
            "py_lines_added": pr["py_lines_added"],
            "findings": tp + fp,
            "tp": tp,
            "fp": fp,
            "fn_certain": fn_c,
            "fn_uncertain": fn_u,
        }
        if pr["id"] in saved:
            row["parse_issues"] = saved[pr["id"]]["parse_issues"]
        per_pr.append(row)

    tot = [sum(c[i] for c in rule_counts.values()) for i in range(4)]
    exercised = [r for r, c in rule_counts.items() if any(c)]
    report["sample"] = {
        "prs": len(prs),
        "repositories": len({p.get("repo") for p in prs}),
        "py_lines_added": sum(p["py_lines_added"] for p in prs),
        "agents": dict(sorted(Counter(str(p.get("agent")) for p in prs).items())),
        "findings": tot[0] + tot[1],
        "missed_lines": tot[2] + tot[3],
        "empty": not prs,
    }
    if saved:
        report["sample"]["parse_issues"] = sum(v["parse_issues"] for v in saved.values())
    report["overall"] = counts(*tot) | {"reviewer_would_ask_for_change": dict(sorted(reviewer.items()))}
    report["rules"] = {
        "known": len(rules),
        "exercised": exercised,
        "not_exercised": [r for r in rules if r not in exercised],
        "per_rule": {r: counts(*c) for r, c in rule_counts.items()},
    }
    report["per_pr"] = per_pr
    report["comparison_with_published"] = (
        compare(report, published_path) if published_path is not None and published_path.exists() else None
    )
    return report


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _exact_keys(where: str, obj: Any, keys: tuple[str, ...], problems: list[dict[str, str]]) -> bool:
    if not isinstance(obj, dict):
        problems.append(_problem("snapshot_bad_type", f"{where}: expected an object"))
        return False
    for k in sorted(set(keys) - set(obj)):
        problems.append(_problem("snapshot_missing_key", f"{where}: required key {k!r} is missing"))
    for k in sorted(set(obj) - set(keys)):
        problems.append(_problem("snapshot_unknown_key", f"{where}: unknown key {k!r}"))
    return set(obj) == set(keys)


def validate_published(published: Any, problems: list[dict[str, str]]) -> None:
    """Check that published.json is one complete, well-typed snapshot. Records problems; never raises."""
    _exact_keys("published.json", published, PUBLISHED_TOP, problems)
    if not isinstance(published, dict):
        return
    if "source" in published and (not isinstance(published["source"], str) or not published["source"].strip()):
        problems.append(_problem("snapshot_bad_value", "published.json source: must be a non-empty string"))
    if "counts" in published:
        counts_ = published["counts"]
        _exact_keys("published.json counts", counts_, PUBLISHED_COUNTS, problems)
        for name in sorted(set(counts_) & set(PUBLISHED_COUNTS)) if isinstance(counts_, dict) else []:
            v = counts_[name]
            if not _is_int(v) or v < 0:
                problems.append(
                    _problem("snapshot_bad_value", f"published.json counts.{name}: must be a non-negative integer")
                )
    ratios = published.get("ratios")
    if "ratios" not in published:
        return
    _exact_keys("published.json ratios", ratios, PUBLISHED_RATIOS, problems)
    if not isinstance(ratios, dict):
        return
    for name in sorted(set(ratios) & set(PUBLISHED_RATIOS)):
        where = f"published.json ratios.{name}"
        r = ratios[name]
        if not _exact_keys(where, r, PUBLISHED_RATIO_FIELDS, problems):
            continue
        k, n, value, ci = r["numerator"], r["denominator"], r["value_2dp"], r["ci95_2dp"]
        if not (_is_int(k) and _is_int(n) and 0 <= k <= n):
            problems.append(
                _problem("snapshot_bad_value", f"{where}: numerator and denominator must be integers, 0 <= k <= n")
            )
            continue
        if n == 0:
            if value is not None or ci is not None:
                problems.append(
                    _problem("snapshot_bad_value", f"{where}: denominator 0 needs value_2dp and ci95_2dp null")
                )
            continue
        if not _is_number(value) or not 0 <= value <= 1:
            problems.append(_problem("snapshot_bad_value", f"{where}: value_2dp must be a finite number in [0, 1]"))
            continue
        if round(k / n, 2) != value:
            problems.append(_problem("snapshot_bad_value", f"{where}: value_2dp is not numerator/denominator to 2 dp"))
        if not (isinstance(ci, list) and len(ci) == 2 and all(_is_number(x) for x in ci)):
            problems.append(_problem("snapshot_bad_value", f"{where}: ci95_2dp must be a list of 2 finite numbers"))
            continue
        lo, hi = ci
        if not 0 <= lo <= value <= hi <= 1:
            problems.append(
                _problem("snapshot_bad_value", f"{where}: ci95_2dp must satisfy 0 <= low <= value <= high <= 1")
            )


def _same(a: Any, b: Any) -> bool:
    """Equality that does not let True stand for 1 (or False for 0)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    if _is_number(a) and _is_number(b):
        return bool(a == b)
    return type(a) is type(b) and bool(a == b)


def compare(report: dict[str, Any], published_path: Path) -> dict[str, Any]:
    """Compare the recomputed numbers with the published ones. Run after the metrics, never feeds back."""
    rule = (
        "counts must be equal; ratios must have equal numerator and denominator, and value and "
        "interval equal after rounding to 2 decimals, as published"
    )
    snapshot_problems: list[dict[str, str]] = []
    try:
        published, _ = load_json(published_path, snapshot_problems)
    except InputError as e:
        snapshot_problems.append(_problem("snapshot_unreadable", str(e)))
        published = None
    if published is not None:
        validate_published(published, snapshot_problems)
    if snapshot_problems:
        return {
            "source": published.get("source") if isinstance(published, dict) else None,
            "rule": rule,
            "all_match": False,
            "rows": [],
            "snapshot_problems": sorted(snapshot_problems, key=lambda p: (p["code"], p["message"])),
        }
    rows: list[dict[str, Any]] = []
    recomputed_counts = {
        "prs": report["sample"]["prs"],
        "py_lines_added": report["sample"]["py_lines_added"],
        "findings": report["sample"]["findings"],
        "fn_uncertain": report["overall"]["fn_uncertain"],
        "rules_exercised": len(report["rules"]["exercised"]),
        "rules_known": report["rules"]["known"],
    }
    for name, want in sorted(published["counts"].items()):
        got = recomputed_counts.get(name)
        rows.append({"metric": name, "published": want, "recomputed": got, "match": _same(got, want)})
    for name, want in sorted(published["ratios"].items()):
        r = report["overall"][name]
        got_ci = None if r["ci95"] is None else [round(x, 2) for x in r["ci95"]]
        got = {
            "numerator": r["numerator"],
            "denominator": r["denominator"],
            "value_2dp": None if r["value"] is None else round(r["value"], 2),
            "ci95_2dp": got_ci,
        }
        rows.append({"metric": name, "published": want, "recomputed": got, "match": _same(got, want)})
    complete = sorted(r["metric"] for r in rows) == sorted(PUBLISHED_COUNTS + PUBLISHED_RATIOS)
    return {
        "source": published.get("source"),
        "rule": rule,
        "all_match": complete and bool(rows) and all(r["match"] for r in rows),
        "rows": rows,
    }


# ---------------------------------------------------------------- output


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _r(r: dict[str, Any]) -> str:
    if not r["defined"]:
        return f"undefined ({r['numerator']} / 0)"
    lo, hi = r["ci95"]
    return f"{r['numerator']} / {r['denominator']} = {r['value']:.2f}  (95% Wilson {lo:.2f} to {hi:.2f})"


def to_text(report: dict[str, Any]) -> str:
    out = [f"agent-diff-guard real-world eval report ({report['mode']})", "", report["notice"], ""]
    out.append(
        f"inputs: prs.json sha256 {report['inputs']['prs.json']['sha256'][:12]}, "
        f"labels.json sha256 {report['inputs']['labels.json']['sha256'][:12]}"
    )
    if "results" in report["inputs"]:
        out.append(f"saved results sha256 {report['inputs']['results']['sha256'][:12]}")
    if not report["valid"]:
        out += ["", f"INVALID INPUT: {len(report['problems'])} problem(s); no metrics computed."]
        out += [f"  [{p['code']}] {p['message']}" for p in report["problems"]]
        return "\n".join(out) + "\n"
    s, o, rules = report["sample"], report["overall"], report["rules"]
    out += [
        "",
        f"sample: {s['prs']} PRs in {s['repositories']} repositories, {s['py_lines_added']} added .py lines"
        + (" (EMPTY SAMPLE: every ratio is undefined)" if s["empty"] else ""),
        f"findings: {s['findings']}   TP {o['tp']}   FP {o['fp']}   "
        f"FN certain {o['fn_certain']}   FN uncertain {o['fn_uncertain']}",
    ]
    if "parse_issues" in s:
        out.append(f"parse issues in saved results: {s['parse_issues']}")
    out += [
        "",
        f"precision                            {_r(o['precision'])}",
        f"recall A, certain misses only        {_r(o['recall_certain'])}",
        f"recall B, uncertain misses counted   {_r(o['recall_with_uncertain'])}",
        "",
        "Interval: Wilson score, z = 1.96, no continuity correction; assumes independent occurrences.",
        f"rule coverage: {len(rules['exercised'])} of {rules['known']} rules exercised: "
        f"{', '.join(rules['exercised']) or 'none'}",
        f"not exercised (the sample says nothing about them): {', '.join(rules['not_exercised']) or 'none'}",
        "",
        "| Rule | TP | FP | FN certain | FN uncertain |",
        "|---|---|---|---|---|",
    ]
    for r in rules["exercised"]:
        c = rules["per_rule"][r]
        out.append(f"| {r} | {c['tp']} | {c['fp']} | {c['fn_certain']} | {c['fn_uncertain']} |")
    cmp_ = report["comparison_with_published"]
    if cmp_ is not None and "snapshot_problems" in cmp_:
        out += [
            "",
            f"comparison with published numbers: INVALID published.json, {len(cmp_['snapshot_problems'])} "
            "problem(s); nothing compared",
        ]
        out += [f"  [{p['code']}] {p['message']}" for p in cmp_["snapshot_problems"]]
    elif cmp_ is not None:
        out += [
            "",
            f"comparison with published numbers ({cmp_['source']}): "
            + ("all match" if cmp_["all_match"] else "MISMATCH"),
        ]
        out += [
            f"  DIFF {r['metric']}: published {json.dumps(r['published'])}, recomputed {json.dumps(r['recomputed'])}"
            for r in cmp_["rows"]
            if not r["match"]
        ]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--results", type=Path, help="saved scanner results written by run.py --save-results")
    ap.add_argument("--check", action="store_true", help="exit 0 only if the numbers match published.json")
    ap.add_argument("--data-dir", type=Path, default=HERE, help=argparse.SUPPRESS)
    ap.add_argument("--rules-dir", type=Path, default=ROOT / "docs" / "rules", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    d: Path = args.data_dir
    readme = d / "README.md"
    try:
        report = build_report(
            d / "prs.json",
            d / "labels.json",
            args.rules_dir,
            readme_path=readme if readme.exists() else None,
            results_path=args.results,
            published_path=d / "published.json",
        )
    except InputError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_UNREADABLE
    sys.stdout.write(to_json(report) if args.format == "json" else to_text(report))
    if not report["valid"]:
        print(f"error: {len(report['problems'])} problem(s) in the input data; no metrics computed", file=sys.stderr)
        return EXIT_INVALID
    if not args.check:
        return EXIT_OK
    cmp_ = report["comparison_with_published"]
    if cmp_ is None:
        print(f"error: --check needs {d / 'published.json'}, which does not exist", file=sys.stderr)
        return EXIT_SNAPSHOT
    if "snapshot_problems" in cmp_:
        first = cmp_["snapshot_problems"][0]["message"]
        n = len(cmp_["snapshot_problems"])
        print(f"error: published.json is not a valid snapshot ({n} problem(s)), first: {first}", file=sys.stderr)
        return EXIT_SNAPSHOT
    if not cmp_["all_match"]:
        diffs = [r["metric"] for r in cmp_["rows"] if not r["match"]]
        print(f"error: recomputed numbers differ from published.json: {', '.join(diffs)}", file=sys.stderr)
        return EXIT_INVALID
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
