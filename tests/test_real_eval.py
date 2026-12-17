import json
import re
from pathlib import Path

REAL = Path(__file__).resolve().parents[1] / "evals" / "real"
SHA = re.compile(r"^[0-9a-f]{40}$")


def test_twenty_prs_with_full_shas_and_one_per_repository() -> None:
    prs = json.loads((REAL / "prs.json").read_text())
    assert len(prs) == 20
    assert len({p["repo"] for p in prs}) == 20
    for p in prs:
        assert SHA.match(p["base_sha"]) and SHA.match(p["head_sha"]), p["id"]
        assert p["url"] == f"https://github.com/{p['repo']}/pull/{p['number']}"
        assert p["id"] == f"{p['repo']}#{p['number']}"


def test_every_pr_is_labelled_and_listed_in_the_readme() -> None:
    prs = json.loads((REAL / "prs.json").read_text())
    labels = json.loads((REAL / "labels.json").read_text())["items"]
    readme = (REAL / "README.md").read_text()
    assert set(labels) == {p["id"] for p in prs}
    for p in prs:
        assert f"| {p['url']} | `{p['head_sha'][:7]}` |" in readme, p["id"]
    for item in labels.values():
        for f in item["adg_findings"]:
            assert isinstance(f["matches_rule_pattern"], bool)
        for m in item["missed"]:
            assert isinstance(m["certain"], bool) and m["lines"]
