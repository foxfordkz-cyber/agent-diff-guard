"""Choose the releases of this evaluation by the rule in README.md and write releases.json.

Usage: python evals/releases/select_releases.py --cache /tmp/adg-releases

Needs network access and the `gh` command, signed in. Prints every candidate it skipped with the reason.
Stars and releases change, so a later run can choose other repositories: releases.json is the record.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

from scan_releases import checkout, python_lines_added

HERE = Path(__file__).resolve().parent
TOPICS = [
    *("django", "flask", "fastapi", "cli", "llm", "machine-learning"),
    *("database", "security", "web-scraping", "devops", "bot", "testing"),
]
PER_TOPIC = 2
MIN_LINES, MAX_LINES = 1_000, 40_000
RELEASES_BACK = 15
GITHUB_REPO = re.compile(r"github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#?\"]|$)")


def gh(path: str) -> Any:
    done = subprocess.run(["gh", "api", path], capture_output=True, encoding="utf-8", timeout=120)
    if done.returncode:
        raise LookupError(done.stderr.strip().splitlines()[-1])
    return json.loads(done.stdout)


def used_before() -> set[str]:
    """Repositories of the earlier samples, lower case."""
    prs = json.loads((HERE.parent / "real" / "prs.json").read_text(encoding="utf-8"))
    used = {pr["repo"].lower() for pr in prs}
    packages = json.loads((HERE.parent / "corpus" / "packages.json").read_text(encoding="utf-8"))
    for package in (p for split in packages.values() for p in split):
        url = f"https://pypi.org/pypi/{package['name']}/json"
        with urllib.request.urlopen(url, timeout=60) as response:
            info = json.load(response)["info"]
        links = " ".join([*(info["project_urls"] or {}).values(), info["home_page"] or ""])
        used |= {m.lower() for m in GITHUB_REPO.findall(links.replace(" ", '"') + '"')}
    return used


def pick(repo: str, cache: Path) -> dict[str, Any]:
    """The two commits to compare, or LookupError with the reason to skip the repository."""
    releases = [r for r in gh(f"repos/{repo}/releases?per_page=100") if not r["draft"] and not r["prerelease"]]
    releases.sort(key=lambda r: r["published_at"], reverse=True)
    if len(releases) < 2:
        raise LookupError("fewer than two releases")
    head = releases[0]
    for base in releases[1 : RELEASES_BACK + 1]:
        try:
            compared = gh(f"repos/{repo}/compare/{base['tag_name']}...{head['tag_name']}")
        except LookupError:  # a tag that is gone, or two histories with no common commit
            continue
        # The API lists at most 300 files, so this is a lower bound; git gives the exact number below.
        listed = sum(f["additions"] for f in compared.get("files", []) if f["filename"].endswith(".py"))
        if listed < MIN_LINES:
            continue
        if listed > MAX_LINES:
            raise LookupError(f"at least {listed} added lines")
        entry = {
            "repo": repo,
            "url": f"https://github.com/{repo}/releases/tag/{head['tag_name']}",
            "base_tag": base["tag_name"],
            "head_tag": head["tag_name"],
            "published_at": head["published_at"],
            "base_sha": compared["merge_base_commit"]["sha"],
            "head_sha": gh(f"repos/{repo}/commits/{head['tag_name']}")["sha"],
        }
        entry["py_lines_added"] = python_lines_added(checkout(cache, entry), entry)
        if entry["py_lines_added"] > MAX_LINES:
            raise LookupError(f"{entry['py_lines_added']} added lines")
        return entry
    raise LookupError(f"no earlier release with {MIN_LINES} added lines")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--resume", action="store_true", help="keep releases.json and go on with the topics it lacks")
    args = ap.parse_args()
    taken = used_before()
    chosen: list[dict[str, Any]] = []
    if args.resume:
        chosen = json.loads((HERE / "releases.json").read_text(encoding="utf-8"))
        taken |= {entry["repo"].lower() for entry in chosen}
    done = {entry["topic"] for entry in chosen}
    for topic in (t for t in TOPICS if t not in done):
        query = f"topic:{topic}+language:python+archived:false+fork:false"
        found = 0
        for item in gh(f"search/repositories?q={query}&sort=stars&order=desc&per_page=50")["items"]:
            repo = item["full_name"]
            if repo.lower() in taken:
                print(f"{topic}: skipped {repo}: used before", flush=True)
                continue
            try:
                entry = pick(repo, args.cache)
            except (LookupError, subprocess.CalledProcessError) as exc:
                print(f"{topic}: skipped {repo}: {exc}", flush=True)
                continue
            chosen.append({"topic": topic, "stars": item["stargazers_count"], **entry})
            print(f"{topic}: took {repo} {entry['base_tag']}...{entry['head_tag']}", flush=True)
            (HERE / "releases.json").write_text(json.dumps(chosen, indent=2) + "\n", encoding="utf-8", newline="\n")
            taken.add(repo.lower())
            found += 1
            if found == PER_TOPIC:
                break


if __name__ == "__main__":
    main()
