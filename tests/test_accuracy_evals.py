"""The numbers in evals/mistakes/README.md and evals/pull_requests/README.md are those of the files next to them."""

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1] / "evals"


def test_the_readme_lists_the_mistakes_that_are_missed() -> None:
    script = EVALS / "mistakes" / "run.py"
    out = subprocess.run([sys.executable, str(script)], check=True, capture_output=True, text=True, timeout=120).stdout
    missed = re.findall(r"^MISSED \w+ (\S+)$", out, re.MULTILINE)
    found = re.findall(r"^found  \w+ (\S+)$", out, re.MULTILINE)
    assert "also reported" not in out
    readme = (EVALS / "mistakes" / "README.md").read_text(encoding="utf-8")
    assert re.findall(r"^\| `([\w-]+)` \|", readme, re.MULTILINE) == missed
    assert len(missed) + len(found) == 25
    assert f"| {len(found)} of 25 (" in readme


def test_every_finding_in_the_60_pull_requests_is_judged() -> None:
    folder = EVALS / "pull_requests"
    prs = json.loads((folder / "prs.json").read_text(encoding="utf-8"))
    assert len({(pr["repo"], pr["number"]) for pr in prs}) == 60
    assert set(Counter(pr["kind"] for pr in prs).values()) == {15}
    labels = json.loads((folder / "labels.json").read_text(encoding="utf-8"))["findings"]
    for row in labels:
        assert (row["repo"], row["number"]) in {(pr["repo"], pr["number"]) for pr in prs}
        assert row["label"] in {"right", "harmless", "wrong"} and row["reason"]
    readme = (folder / "README.md").read_text(encoding="utf-8")
    first = [r["label"] for r in labels if r["first_scan"]]
    now = [r["label"] for r in labels if r["after_repairs"]]
    assert f"| Wrong | {first.count('wrong')} | {now.count('wrong')} |" in readme
    assert f"| Right | {first.count('right')} | {now.count('right')} |" in readme
    assert f"{len(first) - first.count('wrong')} of {len(first)} (" in readme
