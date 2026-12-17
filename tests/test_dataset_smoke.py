"""The evaluation set must scan without crashing. Accuracy is the benchmark's job, not this."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_diff_guard.engine import scan
from agent_diff_guard.sources import InMemorySource

DATASET = Path(__file__).resolve().parents[1] / "evals" / "dataset.json"
CASES: list[dict[str, Any]] = json.loads(DATASET.read_text())["cases"]


def test_dataset_shape() -> None:
    assert len(CASES) == 25
    assert sum(len(c["expected"]) for c in CASES) == 46


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_case_scans_and_reports_expected_parse_issues(case: dict[str, Any]) -> None:
    result = scan(case["diff"], InMemorySource(case["files"]))
    assert sorted({i.path for i in result.parse_issues}) == sorted(case["expected_parse_issues"])
