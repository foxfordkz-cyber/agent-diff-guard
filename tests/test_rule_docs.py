"""docs/rules/ADGxxx.md: one page per rule, every SARIF helpUri resolves to one, and each page's
Bad example triggers its rule while its Good example does not."""

import re
from pathlib import Path

import pytest
from conftest import ScanChange

from agent_diff_guard.models import RuleId
from agent_diff_guard.rules import DOCS_URL, REPO_URL, RULES
from agent_diff_guard.sarif import to_sarif

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "rules"
SECTIONS = ["What it reports", "Why it matters", "Bad", "Good", "Known misses"]
# Declares what the examples import, so ADG003 stays quiet except in its own Bad example.
DOCS_PYPROJECT = (
    '[project]\nname = "docs"\nversion = "0"\ndependencies = [\n'
    '  "requests", "httpx", "PyYAML", "fastapi", "django", "tenacity", "anthropic", "stripe",\n]\n'
)
# ADG007's examples import from a first-party `shop` package.
PRE = {"pyproject.toml": DOCS_PYPROJECT, "shop/__init__.py": "", "shop/models.py": "Order = Customer = None\n"}
ALL_RULES = sorted(RULES, key=lambda r: r.value)


def _doc(rule: RuleId) -> str:
    return (DOCS / f"{rule.value}.md").read_text(encoding="utf-8")


def _sections(text: str) -> dict[str, str]:
    parts = re.split(r"^## (.+)$", text, flags=re.MULTILINE)
    return {parts[i].strip(): parts[i + 1] for i in range(1, len(parts), 2)}


def _example(text: str, section: str) -> str:
    blocks: list[str] = re.findall(r"```python\n(.*?)```", _sections(text)[section], flags=re.DOTALL)
    assert len(blocks) == 1, f"{section}: expected one python block, found {len(blocks)}"
    return blocks[0]


def _doc_path(uri: str) -> Path:
    prefix = f"{REPO_URL}/blob/main/"
    assert uri.startswith(prefix), uri
    return ROOT / uri.removeprefix(prefix)


def test_one_page_per_rule() -> None:
    assert {p.stem for p in DOCS.glob("*.md")} == {r.value for r in RuleId}


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.value)
def test_help_uri_has_a_file(rule: RuleId) -> None:
    uri = RULES[rule].help_uri
    assert uri == f"{DOCS_URL}/{rule.value}.md"
    assert _doc_path(uri).is_file(), uri


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.value)
def test_page_layout(rule: RuleId) -> None:
    text = _doc(rule)
    assert text.splitlines()[0] == f"# {rule.value} {RULES[rule].name}"
    assert list(_sections(text)) == SECTIONS
    assert re.search(r"\]\(https://[^)]+\)", _sections(text)["Why it matters"]), "no source link"


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.value)
def test_bad_example_triggers_the_rule(rule: RuleId, scan_change: ScanChange) -> None:
    report = scan_change({"example.py": _example(_doc(rule), "Bad")}, pre=PRE)
    assert rule in {f.rule_id for f in report.findings}


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.value)
def test_good_example_is_clean(rule: RuleId, scan_change: ScanChange) -> None:
    report = scan_change({"example.py": _example(_doc(rule), "Good")}, pre=PRE)
    assert [f.rule_id.value for f in report.findings] == []


def test_every_helpuri_in_a_sarif_run_has_a_file(scan_change: ScanChange) -> None:
    post = {f"bad_{r.value.lower()}.py": _example(_doc(r), "Bad") for r in ALL_RULES}
    sarif = to_sarif(scan_change(post, pre=PRE))
    descriptors = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert {d["id"] for d in descriptors} == {r.value for r in RuleId}
    for d in descriptors:
        assert _doc_path(d["helpUri"]).is_file(), d["helpUri"]
