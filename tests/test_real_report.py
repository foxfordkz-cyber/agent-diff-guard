"""evals/real/report.py: offline, deterministic rebuild of the real-world eval report."""

from __future__ import annotations

import importlib.util
import json
import math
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
    # a well-formed snapshot that is internally consistent (1/10, Wilson 0.02-0.40) but not what the labels give
    pub["ratios"]["recall_with_uncertain"] = {
        "numerator": 1,
        "denominator": 10,
        "value_2dp": 0.1,
        "ci95_2dp": [0.02, 0.4],
    }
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


# ---------------------------------------------------------------- the published snapshot, through the CLI


def cli(d: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REAL / "report.py"), "--data-dir", str(d), "--rules-dir", str(RULES_DIR), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def copy_with_snapshot(tmp_path: Path, mutate: Any) -> Path:
    """Copy the committed sample and replace published.json by mutate(published) (a dict, or raw text)."""
    d = tmp_path / "copy"
    shutil.copytree(REAL, d)
    pub = json.loads((d / "published.json").read_text())
    new = mutate(pub)
    (d / "published.json").write_text(new if isinstance(new, str) else json.dumps(new))
    return d


def _set(path: str, value: Any) -> Any:
    def mutate(pub: dict[str, Any]) -> dict[str, Any]:
        *parents, last = path.split(".")
        node = pub
        for k in parents:
            node = node[k]
        node[last] = value
        return pub

    return mutate


def _drop(path: str) -> Any:
    def mutate(pub: dict[str, Any]) -> dict[str, Any]:
        *parents, last = path.split(".")
        node = pub
        for k in parents:
            node = node[k]
        del node[last]
        return pub

    return mutate


def _text(f: Any) -> Any:
    return lambda pub: f(json.dumps(pub, indent=2))


BROKEN_SNAPSHOTS = [
    ("empty_counts_and_ratios", lambda pub: {**pub, "counts": {}, "ratios": {}}, "snapshot_missing_key"),
    ("empty_object", lambda pub: {}, "snapshot_missing_key"),
    ("ratio_dropped", _drop("ratios.recall_with_uncertain"), "snapshot_missing_key"),
    ("count_dropped", _drop("counts.findings"), "snapshot_missing_key"),
    ("ratio_field_dropped", _drop("ratios.precision.ci95_2dp"), "snapshot_missing_key"),
    ("true_for_1_count", _set("counts.findings", True), "snapshot_bad_value"),
    ("true_for_1_numerator", _set("ratios.precision.numerator", True), "snapshot_bad_value"),
    ("float_count", _set("counts.prs", 20.0), "snapshot_bad_value"),
    ("negative_count", _set("counts.prs", -20), "snapshot_bad_value"),
    ("string_count", _set("counts.prs", "20"), "snapshot_bad_value"),
    ("unknown_ratio", _set("ratios.f1", {"numerator": 1, "denominator": 1}), "snapshot_unknown_key"),
    ("unknown_count", _set("counts.bogus", 3), "snapshot_unknown_key"),
    ("unknown_ratio_field", _set("ratios.precision.z", 1.96), "snapshot_unknown_key"),
    ("unknown_top_key", _set("extra", 1), "snapshot_unknown_key"),
    ("counts_not_object", _set("counts", [20]), "snapshot_bad_type"),
    ("empty_source", _set("source", " "), "snapshot_bad_value"),
    ("numerator_above_denominator", _set("ratios.precision.numerator", 2), "snapshot_bad_value"),
    ("value_not_k_over_n", _set("ratios.recall_with_uncertain.value_2dp", 0.12), "snapshot_bad_value"),
    ("value_above_1", _set("ratios.precision.value_2dp", 1.5), "snapshot_bad_value"),
    ("interval_reversed", _set("ratios.recall_with_uncertain.ci95_2dp", [0.44, 0.02]), "snapshot_bad_value"),
    ("interval_misses_value", _set("ratios.recall_with_uncertain.ci95_2dp", [0.2, 0.44]), "snapshot_bad_value"),
    ("interval_one_bound", _set("ratios.precision.ci95_2dp", [0.21]), "snapshot_bad_value"),
    ("interval_bool_bound", _set("ratios.precision.ci95_2dp", [0.21, True]), "snapshot_bad_value"),
    (
        "zero_denominator_with_value",
        _set("ratios.precision", {"numerator": 0, "denominator": 0, "value_2dp": 0.0, "ci95_2dp": [0.0, 1.0]}),
        "snapshot_bad_value",
    ),
    ("infinite_number", _text(lambda t: t.replace('"value_2dp": 0.11', '"value_2dp": 1e999')), "snapshot_bad_value"),
    ("nan", _text(lambda t: t.replace('"value_2dp": 0.11', '"value_2dp": NaN')), "snapshot_unreadable"),
    ("corrupt_json", lambda pub: "{not json", "snapshot_unreadable"),
    ("truncated_json", _text(lambda t: t[: len(t) // 2]), "snapshot_unreadable"),
    ("not_utf8", lambda pub: pub, "snapshot_unreadable"),  # the test writes raw bytes
    ("duplicate_key", _text(lambda t: t.replace('"prs": 20,', '"prs": 20, "prs": 20,')), "duplicate_key"),
]


@pytest.mark.parametrize(("case", "mutate", "code"), BROKEN_SNAPSHOTS, ids=[c[0] for c in BROKEN_SNAPSHOTS])
def test_check_rejects_a_broken_snapshot_without_traceback(tmp_path: Path, case: str, mutate: Any, code: str) -> None:
    if case == "not_utf8":
        d = tmp_path / "copy"
        shutil.copytree(REAL, d)
        (d / "published.json").write_bytes(b'{"source": "\xff"}')
    else:
        d = copy_with_snapshot(tmp_path, mutate)
    as_json = cli(d, "--check", "--format", "json")
    assert as_json.returncode == 3, as_json.stderr
    assert "Traceback" not in as_json.stderr + as_json.stdout
    assert as_json.stderr.startswith("error: published.json is not a valid snapshot")
    assert as_json.stderr.count("\n") == 1
    cmp_ = json.loads(as_json.stdout)["comparison_with_published"]
    assert cmp_["all_match"] is False and cmp_["rows"] == []
    assert code in {p["code"] for p in cmp_["snapshot_problems"]}
    as_text = cli(d, "--check")
    assert as_text.returncode == 3 and "Traceback" not in as_text.stderr + as_text.stdout
    assert "INVALID published.json" in as_text.stdout and "all match" not in as_text.stdout


def test_broken_snapshot_without_check_keeps_the_report_contract(tmp_path: Path) -> None:
    d = copy_with_snapshot(tmp_path, lambda pub: {**pub, "counts": {}, "ratios": {}})
    out = cli(d, "--format", "json")
    assert out.returncode == 0 and out.stderr == ""
    rep = json.loads(out.stdout)
    assert rep["valid"] and rep["overall"]["tp"] == 1
    assert rep["comparison_with_published"]["all_match"] is False


def test_missing_snapshot_fails_check_but_not_the_plain_report(tmp_path: Path) -> None:
    d = tmp_path / "copy"
    shutil.copytree(REAL, d)
    (d / "published.json").unlink()
    for fmt in ("json", "text"):
        checked = cli(d, "--check", "--format", fmt)
        assert checked.returncode == 3 and "Traceback" not in checked.stderr
        assert checked.stderr.startswith("error: --check needs ") and "published.json" in checked.stderr
    plain = cli(d, "--format", "json")
    assert plain.returncode == 0 and plain.stderr == ""
    assert json.loads(plain.stdout)["comparison_with_published"] is None
    text = cli(d)
    assert text.returncode == 0 and "comparison with published" not in text.stdout


def test_valid_snapshot_with_a_different_number_exits_1_naming_it(tmp_path: Path) -> None:
    d = copy_with_snapshot(tmp_path, _set("counts.py_lines_added", 3061))
    for fmt in ("json", "text"):
        out = cli(d, "--check", "--format", fmt)
        assert out.returncode == 1 and "Traceback" not in out.stderr
        assert out.stderr.strip() == "error: recomputed numbers differ from published.json: py_lines_added"
    assert "DIFF py_lines_added" in cli(d, "--check").stdout


def test_zero_denominator_snapshot_is_accepted_when_it_says_undefined(tmp_path: Path) -> None:
    d = write(tmp_path / "d", [pr("a/x", 1, 7)], {"a/x#1": item()})
    undefined = {"numerator": 0, "denominator": 0, "value_2dp": None, "ci95_2dp": None}
    snapshot: dict[str, Any] = {
        "source": "synthetic fixture",
        "counts": {
            "prs": 1,
            "py_lines_added": 7,
            "findings": 0,
            "fn_uncertain": 0,
            "rules_exercised": 0,
            "rules_known": 12,
        },
        "ratios": {name: undefined for name in ("precision", "recall_certain", "recall_with_uncertain")},
    }
    (d / "published.json").write_text(json.dumps(snapshot))
    out = cli(d, "--check", "--format", "json")
    assert out.returncode == 0, out.stderr
    rep = json.loads(out.stdout)
    assert rep["comparison_with_published"]["all_match"] is True
    assert rep["overall"]["precision"]["value"] is None
    # claiming 0.00 for an undefined ratio is a snapshot error, not a match
    snapshot["ratios"]["precision"] = {"numerator": 0, "denominator": 0, "value_2dp": 0.0, "ci95_2dp": None}
    (d / "published.json").write_text(json.dumps(snapshot))
    assert cli(d, "--check").returncode == 3


def test_same_does_not_let_true_stand_for_1() -> None:
    assert not report_mod._same(True, 1) and not report_mod._same(1, True) and not report_mod._same(False, 0)
    assert not report_mod._same({"n": True}, {"n": 1}) and not report_mod._same([0.21, True], [0.21, 1.0])
    assert report_mod._same(1, 1.0) and report_mod._same({"a": [1, 0.5]}, {"a": [1, 0.5]})
    assert not report_mod._same(None, 0) and not report_mod._same({"a": 1}, {"a": 1, "b": 2})


def test_committed_report_is_unchanged_and_reproducible_through_the_cli() -> None:
    runs = [cli(REAL, "--check", "--format", "json") for _ in range(2)]
    assert all(r.returncode == 0 and r.stderr == "" for r in runs)
    assert runs[0].stdout == runs[1].stdout
    rep = json.loads(runs[0].stdout)
    cmp_ = rep["comparison_with_published"]
    assert cmp_["all_match"] is True and "snapshot_problems" not in cmp_
    assert sorted(r["metric"] for r in cmp_["rows"]) == sorted(
        report_mod.PUBLISHED_COUNTS + report_mod.PUBLISHED_RATIOS
    )
    text = cli(REAL, "--check")
    assert text.returncode == 0 and "all match" in text.stdout


# ---------------------------------------------------------------- the interval, checked independently


def test_one_in_nine_upper_bound_rounds_up_to_0_44() -> None:
    """1/9 at the stated z = 1.96: upper bound 0.435006..., which rounds to the published 0.44."""
    lo, hi = report_mod.wilson(1, 9)
    assert report_mod.Z_95 == 1.96
    assert round(hi, 6) == 0.435006 and round(hi, 2) == 0.44
    assert round(lo, 6) == 0.01989 and round(lo, 2) == 0.02
    rep = run(REAL)[2]
    assert rep is not None
    assert rep["overall"]["recall_with_uncertain"]["ci95"] == [0.01989, 0.435006]


def wilson_by_quadratic(k: int, n: int, z: float) -> tuple[float, float]:
    """Wilson bounds as the roots of (n + z^2) p^2 - (2k + z^2) p + k^2 / n = 0, i.e. |k/n - p| = z sqrt(p(1-p)/n)."""
    a, b, c = n + z * z, -(2 * k + z * z), k * k / n
    disc = math.sqrt(b * b - 4 * a * c)
    return ((-b - disc) / (2 * a), (-b + disc) / (2 * a))


def test_wilson_matches_an_independent_formula_for_every_k() -> None:
    for n in range(1, 61):
        for k in range(n + 1):
            lo, hi = report_mod.wilson(k, n)
            qlo, qhi = wilson_by_quadratic(k, n, 1.96)
            assert math.isclose(lo, max(0.0, qlo), abs_tol=1e-12), (k, n)
            assert math.isclose(hi, min(1.0, qhi), abs_tol=1e-12), (k, n)


def test_report_intervals_match_the_independent_formula_on_a_synthetic_sample(tmp_path: Path) -> None:
    # 7 findings (5 TP, 2 FP), 3 certain and 4 uncertain misses across three PRs
    prs = [pr("a/x", 1, 50), pr("b/y", 2, 40), pr("c/z", 3, 30)]
    items = {
        "a/x#1": item([finding("ADG008", "x.py", n) for n in (1, 2, 3)] + [finding("ADG010", "x.py", 9, ok=False)]),
        "b/y#2": item(
            [finding("ADG001", "y.py", 4), finding("ADG001", "y.py", 5), finding("ADG006", "y.py", 6, ok=False)],
            [miss("ADG008", "y.py", [10, 11], True)],
        ),
        "c/z#3": item(missed=[miss("ADG001", "z.py", [1], True), miss("ADG003", "z.py", [2, 3, 4, 5], False)]),
    }
    rep = run(write(tmp_path, prs, items))[2]
    assert rep is not None and rep["valid"]
    o = rep["overall"]
    assert (o["tp"], o["fp"], o["fn_certain"], o["fn_uncertain"]) == (5, 2, 3, 4)
    for name, (k, n) in {"precision": (5, 7), "recall_certain": (5, 8), "recall_with_uncertain": (5, 12)}.items():
        r = o[name]
        assert (r["numerator"], r["denominator"]) == (k, n)
        assert r["value"] == round(k / n, 6)
        qlo, qhi = wilson_by_quadratic(k, n, 1.96)
        assert r["ci95"] == [round(max(0.0, qlo), 6), round(min(1.0, qhi), 6)], name
