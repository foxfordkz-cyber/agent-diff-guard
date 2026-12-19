"""evals/real/report.py: offline, deterministic rebuild of the real-world eval report."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_diff_guard.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "evals" / "real"
RULES_DIR = ROOT / "docs" / "rules"

_spec = importlib.util.spec_from_file_location("adg_real_report", REAL / "report.py")
assert _spec is not None and _spec.loader is not None
report_mod: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report_mod)


def pr(repo: str, number: int, lines: int = 10, agent: str = "copilot") -> dict[str, Any]:
    return {
        "id": f"{repo}#{number}",
        "agent": agent,
        "url": f"https://github.com/{repo}/pull/{number}",
        "repo": repo,
        "number": number,
        "py_lines_added": lines,
    }


def finding(rule: str, path: str, line: int, ok: bool = True) -> dict[str, Any]:
    return {"rule_id": rule, "path": path, "line": line, "matches_rule_pattern": ok}


def miss(rule: str, path: str, lines: list[int], certain: bool) -> dict[str, Any]:
    return {"rule_id": rule, "path": path, "lines": lines, "certain": certain}


def item(findings: list[dict[str, Any]] | None = None, missed: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"adg_findings": findings or [], "missed": missed or [], "notes": []}


def write(d: Path, prs: Any, items: Any, labels_text: str | None = None) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "prs.json").write_text(json.dumps(prs))
    (d / "labels.json").write_text(labels_text if labels_text is not None else json.dumps({"items": items}))
    return d


def run(d: Path, *extra: str) -> tuple[int, str, dict[str, Any] | None]:
    """Run main() on a data dir; return exit code, text output and the JSON report (if valid JSON)."""
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = report_mod.main(["--data-dir", str(d), "--rules-dir", str(RULES_DIR), "--format", "json", *extra])
    text = buf.getvalue()
    return code, text, json.loads(text) if text else None


def codes(rep: dict[str, Any]) -> set[str]:
    return {p["code"] for p in rep["problems"]}


# ---------------------------------------------------------------- the committed sample


def test_committed_sample_reproduces_the_published_numbers() -> None:
    code, _, rep = run(REAL, "--check")
    assert code == 0 and rep is not None
    assert rep["valid"] and rep["mode"] == "annotations_only"
    assert rep["scanner_run_by_this_report"] is False
    assert "not a fresh scan" in rep["notice"] and "statistics of the annotations" in rep["notice"]
    assert rep["sample"]["prs"] == 20 and rep["sample"]["py_lines_added"] == 3060
    o = rep["overall"]
    assert (o["tp"], o["fp"], o["fn_certain"], o["fn_uncertain"]) == (1, 0, 0, 8)
    assert o["recall_with_uncertain"]["denominator"] == 9
    assert rep["rules"]["exercised"] == ["ADG003", "ADG008"]
    assert rep["comparison_with_published"]["all_match"] is True


def test_rule_pages_are_the_rules_the_package_defines() -> None:
    assert report_mod.known_rules(RULES_DIR) == sorted(RULES)


def test_one_command_from_the_readme_runs_offline_in_a_subprocess() -> None:
    readme = (REAL / "README.md").read_text()
    assert "python evals/real/report.py --check" in readme
    out = subprocess.run(
        [sys.executable, "evals/real/report.py", "--check"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert "not a fresh scan" in out.stdout and "all match" in out.stdout


def test_json_is_byte_identical_across_runs_and_line_endings(tmp_path: Path) -> None:
    first = run(REAL)[1]
    assert first == run(REAL)[1]
    crlf = tmp_path / "crlf"
    crlf.mkdir()
    for name in ("prs.json", "labels.json", "published.json", "README.md"):
        (crlf / name).write_bytes((REAL / name).read_bytes().replace(b"\n", b"\r\n"))
    assert run(crlf)[1] == first


# ---------------------------------------------------------------- empty and small samples


def test_empty_sample_is_valid_and_every_ratio_is_undefined(tmp_path: Path) -> None:
    code, _, rep = run(write(tmp_path, [], {}))
    assert code == 0 and rep is not None and rep["valid"]
    assert rep["sample"]["empty"] and rep["sample"]["prs"] == 0
    for name in ("precision", "recall_certain", "recall_with_uncertain"):
        r = rep["overall"][name]
        assert r == {"numerator": 0, "denominator": 0, "value": None, "ci95": None, "defined": False}
    assert rep["rules"]["exercised"] == []
    text = report_mod.to_text(rep)
    assert "EMPTY SAMPLE" in text and "undefined (0 / 0)" in text


def test_small_sample_counts_both_recall_scenarios(tmp_path: Path) -> None:
    prs = [pr("a/x", 1, 30), pr("b/y", 2, 12, agent="devin")]
    items = {
        "a/x#1": item([finding("ADG008", "x.py", 3), finding("ADG010", "x.py", 9, ok=False)]),
        "b/y#2": item(missed=[miss("ADG008", "y.py", [5], True), miss("ADG003", "y.py", [1, 2], False)]),
    }
    code, _, rep = run(write(tmp_path, prs, items))
    assert code == 0 and rep is not None
    o = rep["overall"]
    assert (o["tp"], o["fp"], o["fn_certain"], o["fn_uncertain"]) == (1, 1, 1, 2)
    assert (o["precision"]["numerator"], o["precision"]["denominator"]) == (1, 2)
    assert (o["recall_certain"]["numerator"], o["recall_certain"]["denominator"]) == (1, 2)
    assert (o["recall_with_uncertain"]["numerator"], o["recall_with_uncertain"]["denominator"]) == (1, 4)
    assert o["precision"]["ci95"] == [0.094529, 0.905471]
    assert rep["sample"]["py_lines_added"] == 42 and rep["sample"]["agents"] == {"copilot": 1, "devin": 1}
    per_rule = rep["rules"]["per_rule"]
    assert per_rule["ADG010"]["fp"] == 1 and not per_rule["ADG010"]["recall_certain"]["defined"]
    assert per_rule["ADG008"]["recall_certain"]["denominator"] == 2
    assert rep["rules"]["exercised"] == ["ADG003", "ADG008", "ADG010"]
    assert [r["findings"] for r in rep["per_pr"]] == [2, 0]
    assert rep["comparison_with_published"] is None  # no published.json in this data dir


def test_zero_true_positives_gives_zero_not_undefined_precision(tmp_path: Path) -> None:
    rep = run(write(tmp_path, [pr("a/x", 1)], {"a/x#1": item([finding("ADG001", "x.py", 1, ok=False)])}))[2]
    assert rep is not None
    assert rep["overall"]["precision"]["value"] == 0.0 and rep["overall"]["precision"]["defined"]
    assert rep["overall"]["recall_certain"]["value"] is None


def test_wilson_interval() -> None:
    assert report_mod.wilson(0, 0) is None
    lo, hi = report_mod.wilson(1, 1)
    assert round(lo, 4) == 0.2065 and hi == 1.0
    lo, hi = report_mod.wilson(1, 9)
    assert (round(lo, 2), round(hi, 2)) == (0.02, 0.44)
    lo, hi = report_mod.wilson(0, 5)
    assert lo == 0.0 and round(hi, 4) == 0.4345


# ---------------------------------------------------------------- invalid and contradictory data


@pytest.mark.parametrize(
    ("prs", "items", "code"),
    [
        ([pr("a/x", 1), pr("b/y", 2)], {"a/x#1": item()}, "missing_label"),
        ([pr("a/x", 1)], {"a/x#1": item(), "c/z#3": item()}, "unknown_reference"),
        ([pr("a/x", 1), pr("a/x", 1)], {"a/x#1": item()}, "duplicate_pr"),
        ([{**pr("a/x", 1), "url": "https://github.com/a/x/pull/2"}], {"a/x#1": item()}, "bad_reference"),
        ([pr("a/x", 1)], {"a/x#1": item([finding("ADG099", "x.py", 1)])}, "unknown_rule"),
        ([pr("a/x", 1)], {"a/x#1": item([finding("ADG001", "x.py", 1)] * 2)}, "duplicate_record"),
        ([pr("a/x", 1)], {"a/x#1": item(missed=[miss("ADG001", "x.py", [4, 4], True)])}, "duplicate_record"),
        (
            [pr("a/x", 1)],
            {"a/x#1": item([finding("ADG001", "x.py", 4)], [miss("ADG001", "x.py", [4], False)])},
            "contradiction",
        ),
        ([pr("a/x", 1)], {"a/x#1": item([{**finding("ADG001", "x.py", 1), "matches_rule_pattern": 1}])}, "bad_value"),
        ([pr("a/x", 1)], {"a/x#1": item(missed=[miss("ADG001", "x.py", [], True)])}, "bad_value"),
        ([pr("a/x", 1)], {"a/x#1": item([finding("ADG001", "/abs/x.py", 1)])}, "bad_value"),
        ([pr("a/x", 1)], {"a/x#1": {"adg_findings": []}}, "bad_type"),
    ],
)
def test_invalid_input_is_reported_and_no_metric_is_computed(tmp_path: Path, prs: Any, items: Any, code: str) -> None:
    exit_code, _, rep = run(write(tmp_path, prs, items))
    assert exit_code == 1 and rep is not None
    assert not rep["valid"] and code in codes(rep)
    assert rep["overall"] is None and rep["sample"] is None
    assert "INVALID INPUT" in report_mod.to_text(rep)


def test_duplicate_json_keys_are_caught(tmp_path: Path) -> None:
    text = '{"items": {"a/x#1": {"adg_findings": [], "missed": []}, "a/x#1": {"adg_findings": [], "missed": []}}}'
    rep = run(write(tmp_path, [pr("a/x", 1)], None, labels_text=text))[2]
    assert rep is not None and "duplicate_key" in codes(rep)


def test_readme_link_to_a_pr_outside_the_sample_is_caught(tmp_path: Path) -> None:
    d = write(tmp_path, [pr("a/x", 1)], {"a/x#1": item()})
    (d / "README.md").write_text("see https://github.com/a/x/pull/1 and https://github.com/q/r/pull/7\n")
    rep = run(d)[2]
    assert rep is not None and codes(rep) == {"unknown_reference"}
    assert "q/r#7" in rep["problems"][0]["message"]


def test_unreadable_json_is_an_input_error(tmp_path: Path) -> None:
    d = write(tmp_path, [], {}, labels_text="{not json")
    assert run(d)[0] == 2


def test_check_fails_when_published_numbers_differ(tmp_path: Path) -> None:
    d = tmp_path / "copy"
    shutil.copytree(REAL, d)
    pub = json.loads((d / "published.json").read_text())
    pub["ratios"]["recall_with_uncertain"]["denominator"] = 10
    (d / "published.json").write_text(json.dumps(pub))
    code, _, rep = run(d, "--check")
    assert code == 1 and rep is not None and rep["valid"]
    assert rep["comparison_with_published"]["all_match"] is False
    # the recomputed metric is what the labels say, not what was published
    assert rep["overall"]["recall_with_uncertain"]["denominator"] == 9


# ---------------------------------------------------------------- saved scanner results


def saved_results(results: dict[str, Any]) -> dict[str, Any]:
    return {"format": "adg-real-results/1", "scanner": {"adg_version": "test", "python": "3.13"}, "results": results}


def adg_finding(rule: str, path: str, line: int) -> dict[str, Any]:
    return {"rule_id": rule, "location": {"path": path, "start_line": line}}


def test_saved_results_that_agree_with_the_labels_are_scored(tmp_path: Path) -> None:
    d = write(
        tmp_path / "d", [pr("a/x", 1), pr("b/y", 2)], {"a/x#1": item([finding("ADG008", "x.py", 3)]), "b/y#2": item()}
    )
    res = tmp_path / "saved.json"
    res.write_text(
        json.dumps(
            saved_results(
                {
                    "a/x#1": {"findings": [adg_finding("ADG008", "x.py", 3)], "parse_issues": []},
                    "b/y#2": {"findings": [], "parse_issues": [{"path": "y.py"}]},
                }
            )
        )
    )
    code, _, rep = run(d, "--results", str(res))
    assert code == 0 and rep is not None and rep["valid"]
    assert rep["mode"] == "saved_results" and "not a fresh scan" in rep["notice"]
    assert rep["scanner_run_by_this_report"] is False
    assert rep["sample"]["parse_issues"] == 1 and rep["overall"]["tp"] == 1
    assert rep["saved_scanner_provenance"]["adg_version"] == "test"


@pytest.mark.parametrize(
    ("results", "code"),
    [
        (
            {"a/x#1": {"findings": [adg_finding("ADG008", "x.py", 3), adg_finding("ADG010", "x.py", 5)]}},
            "contradiction",
        ),
        ({"a/x#1": {"findings": []}}, "contradiction"),
        ({}, "missing_result"),
        (
            {"a/x#1": {"findings": [adg_finding("ADG008", "x.py", 3)]}, "z/z#9": {"findings": []}},
            "unknown_reference",
        ),
    ],
)
def test_saved_results_that_disagree_with_the_labels_are_rejected(
    tmp_path: Path, results: dict[str, Any], code: str
) -> None:
    d = write(tmp_path / "d", [pr("a/x", 1)], {"a/x#1": item([finding("ADG008", "x.py", 3)])})
    res = tmp_path / "saved.json"
    res.write_text(json.dumps(saved_results(results)))
    exit_code, _, rep = run(d, "--results", str(res))
    assert exit_code == 1 and rep is not None and code in codes(rep) and rep["overall"] is None
