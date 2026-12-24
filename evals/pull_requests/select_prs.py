"""Write prs.json: 60 merged pull requests, chosen by the rule in README.md.

Usage: python evals/pull_requests/select_prs.py --cache /tmp/adg-prs
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from github_api import GitHub, Row, Tree

from agent_diff_guard.diff_parser import parse_unified_diff
from agent_diff_guard.project import is_test_code

HERE = Path(__file__).resolve().parent
UNTIL = "2026-12-24T00:00:00Z"
REPOS_PER_KIND, PRS_PER_REPO = 5, 3
MIN_ADDED, MAX_ADDED, MAX_FILES = 20, 2000, 100
# Well-known projects in no earlier sample of evals/. The first five of a kind that pass are taken.
CANDIDATES = {
    kind: names.split()
    for kind, names in {
        "web": "django/django wagtail/wagtail saleor/saleor zulip/zulip pallets/werkzeug vitalik/django-ninja",
        "data": "pandas-dev/pandas scikit-learn/scikit-learn apache/airflow dagster-io/dagster dask/dask "
        "pydata/xarray dbt-labs/dbt",
        "command line": "psf/black aws/aws-cli pypa/pip tox-dev/tox fastapi/typer pre-commit/pre-commit "
        "pallets/click Textualize/textual",
        "async": "home-assistant/core redis/redis-py python-trio/trio aiogram/aiogram temporalio/sdk-python "
        "taskiq-python/taskiq aio-libs/aiokafka MagicStack/asyncpg",
    }.items()
}
QUERY = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: MERGED, first: 50, after: $after, orderBy: {field: CREATED_AT, direction: DESC}) {
      pageInfo { endCursor hasNextPage }
      nodes { number title mergedAt headRefOid changedFiles additions author { login __typename } }
    }
  }
}"""


def merged(github: GitHub, repo: str) -> list[Row]:
    """The 150 newest merged pull requests, newest first."""
    owner, name = repo.split("/")
    found: list[Row] = []
    after: dict[str, str] = {}
    for _ in range(3):
        page = github.query(QUERY, owner=owner, name=name, **after)["repository"]["pullRequests"]
        found += [pr for pr in page["nodes"] if pr["mergedAt"] < UNTIL]
        if not page["pageInfo"]["hasNextPage"]:
            break
        after = {"after": page["pageInfo"]["endCursor"]}
    return found


def python_lines(diff: str) -> tuple[int, int]:
    """(added lines in .py files, those of them outside test code)"""
    files = [f for f in parse_unified_diff(diff) if f.path.endswith(".py") and f.status != "deleted"]
    return sum(len(f.added_lines) for f in files), sum(len(f.added_lines) for f in files if not is_test_code(f.path))


def choose(github: GitHub, repo: str) -> list[Row]:
    chosen: list[Row] = []
    authors: set[str] = set()
    for pr in merged(github, repo):
        author = pr["author"] or {"login": "ghost", "__typename": "User"}
        if author["__typename"] == "Bot" or author["login"] in authors:
            continue
        if pr["changedFiles"] > MAX_FILES or not MIN_ADDED <= pr["additions"] <= 5 * MAX_ADDED:
            continue
        added, outside_tests = python_lines(github.diff(repo, pr["number"]))
        if outside_tests < MIN_ADDED or added > MAX_ADDED:
            continue
        if Tree(github, repo, pr["headRefOid"]).truncated:
            return []
        authors.add(author["login"])
        row = {"repo": repo, "number": pr["number"], "title": pr["title"], "merged_at": pr["mergedAt"]}
        chosen.append({**row, "head_sha": pr["headRefOid"], "py_lines_added": added})
        if len(chosen) == PRS_PER_REPO:
            return chosen
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True)
    github = GitHub(ap.parse_args().cache)
    rows: list[Row] = []
    for kind, repos in CANDIDATES.items():
        taken = 0
        for repo in repos:
            chosen = choose(github, repo) if taken < REPOS_PER_KIND else []
            taken += bool(chosen)
            rows += [{"kind": kind, **row} for row in chosen]
            print(f"{kind:13} {repo:28}", [row["number"] for row in chosen] or "not used", flush=True)
    text = ",\n".join(" " + json.dumps(row, ensure_ascii=False) for row in rows)
    (HERE / "prs.json").write_text(f"[\n{text}\n]\n", encoding="utf-8", newline="\n")
    print(f"{len(rows)} pull requests, {sum(r['py_lines_added'] for r in rows):,} added lines of Python")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
