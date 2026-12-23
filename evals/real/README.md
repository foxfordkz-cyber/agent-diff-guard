# Real-world evaluation: 20 public PRs written by AI coding agents

This is the only evaluation of agent-diff-guard on code written by agents. The synthetic set in
[`evals/`](../) is a regression suite, and [`evals/corpus/`](../corpus/README.md) measures precision on
published packages.

**Result, in one line:** on 20 real agent PRs (3,060 added Python lines) adg reported 1 finding,
and it matched its rule. The hand review found no other occurrence of a documented rule pattern
that it was sure of. One finding is far too few to say how accurate adg is; the intervals below
show how wide the uncertainty is.

## Numbers

Scan of commit `d290432` (PR #4, `feat/pass2-rules`) on Python 3.13.18. Re-run the scan (network) with
`python evals/real/run.py --cache <dir>`. The rules have changed since then, so these numbers do not
describe the current code; see [the scan with 0.2.0](#scan-with-020).

| | Count | Value | 95% Wilson interval |
|---|---|---|---|
| Findings reported | 1 | | |
| Precision: findings that match the rule's documented pattern | 1 of 1 | 1.00 | 0.21 to 1.00 |
| Recall, certain misses only | 1 of 1 | 1.00 | 0.21 to 1.00 |
| Recall, counting the uncertain misses | 1 of 9 | 0.11 | 0.02 to 0.44 |

- **Denominators.** Precision is over the 1 finding adg reported. Recall is over the occurrences of
  a documented rule pattern found by reading every added line of the 20 diffs: 1 certain, plus 8
  uncertain ones (below).
- **The finding.** ADG008 on `dallinger/constraints.py:437` in Dallinger#10253:
  `subprocess.check_output(["uv", "python", "list", ...])` with no `timeout=`. That is the
  documented pattern, so it counts as correct. Whether a reviewer would ask for a change is
  uncertain: it is a local `uv` command in developer tooling, unlikely to hang.
- **The uncertain misses.** 8 import statements in one test file of traceAI#467
  (`httpx`, `pytest`, `requests` and five `opentelemetry` imports) use packages that the nearest
  manifest, `python/frameworks/openai/pyproject.toml`, does not declare. ADG003 does not run there
  because the repository has no manifest at its root, which the rule page lists as a known miss.
  All four packages are real and reach the test environment another way, so they are not the
  hallucinated imports ADG003 is for. They are counted only in the second recall line.
- **Rules never exercised.** No PR contained an occurrence of ADG001, 002, 004, 005, 006, 007, 009,
  010, 011 or 012, so this sample says nothing about those rules.

## Scan with 0.2.0

`run.py` with version 0.2.0 on Python 3.12.10 gives 2 findings, neither of them high:

- the ADG008 finding above;
- ADG003, low, on `import httpx` in traceAI#467 (`tests/test_zai_provider.py:13`): the package is in the
  lockfile but not in the manifest. The labels list this line as an uncertain miss, from when ADG003 did
  not run in that repository. The other 7 uncertain misses are still not reported.

The new finding has no label as a finding, so `run.py` asks for one and `report.py --results` refuses to
compute numbers. There is no precision or recall for 0.2.0 until someone labels it.

Of the 3 files listed below as not analysed, the two with a byte order mark now are, and in
`versioned_static.py` one line is skipped and the rest is checked.

## Check the numbers offline

One command, no network, no install beyond Python 3.11+ (run from the repository root):

```bash
python evals/real/report.py --check
```

It rebuilds the table above from the committed [`prs.json`](prs.json) and [`labels.json`](labels.json),
validates them, and compares the result with [`published.json`](published.json), a transcription of
the numbers above. It exits 0 when they match, 1 when the data is invalid or a number differs, 2 when
`prs.json` or `labels.json` cannot be read, and 3 when `published.json` is missing, is not JSON, or is
not a complete snapshot: every count and ratio present, no unknown key, no duplicate key, integers
(not `true`) for counts, finite numbers, `value_2dp` equal to numerator/denominator, an interval that
contains it, and `null` value and interval for a zero denominator. Each failure prints one `error:`
line on stderr. Without `--check` a missing or broken `published.json` does not change the exit code. `--format json` prints the full report as deterministic JSON (sorted keys,
fixed rounding, no timestamps; input files identified by a sha256 that ignores CRLF line endings).

**What it is not.** It does not run adg and does not open the 20 repositories. No raw scanner output
from the original run is committed, so the findings it scores are the ones the labeller recorded in
`labels.json`: it recomputes the statistics of the annotations, and its output says so. To score a
real scan, run `run.py --cache <dir> --save-results results.json` (network needed) and then
`report.py --results results.json`, which first checks that every saved finding is labelled and every
labelled finding was saved, and refuses to compute numbers otherwise. That mode is also a re-scoring
of a saved run, not a fresh scan.

**Method, fixed in [`report.py`](report.py) before the comparison with the published numbers was run:**

- Unit: one `(rule_id, path, line)` occurrence; each line under `missed` is one occurrence.
- TP: findings with `matches_rule_pattern` true; FP: false. FN certain / FN uncertain: missed lines
  with `certain` true / false. `reviewer_would_ask_for_change` is tallied, not scored.
- Precision = TP / (TP + FP). Recall has two scenarios for the uncertain misses: A treats them as not
  real, TP / (TP + FN certain); B treats all of them as real, TP / (TP + FN certain + FN uncertain).
- 95% interval: Wilson score interval, z = 1.96, no continuity correction, clipped to [0, 1]. It
  assumes independent occurrences; the 8 uncertain misses come from one file, so the real uncertainty
  is wider than shown.
- A ratio with denominator 0 is reported as undefined (value and interval `null`), never as 0 or 1.
- A rule is exercised when it has at least one TP, FP or miss. The report gives TP/FP/FN per rule.
- Validation, all fatal: a PR without labels, labels or a README link for a PR outside `prs.json`,
  a PR listed twice, a duplicate JSON key, a finding or missed line listed twice, the same
  occurrence both reported and missed, an unknown rule id, and wrong types or values.

The recomputation agrees with every published figure: 20 PRs, 3,060 added lines, 1 finding,
TP 1 / FP 0 / FN certain 0 / FN uncertain 8, 2 of 12 rules exercised (ADG003, ADG008), and the three
ratios and intervals in the table above.

## Other things the run showed

- **3 files were not analysed** because Python could not parse them. adg reported each one as a
  parse issue, so nothing was silently skipped, but the added lines in them were not checked:
  - Two files in AssemblyZero#4447 start with a UTF-8 byte order mark. Python itself runs such
    files; adg fails on them. This is a bug in adg.
  - `server/polar/backoffice/versioned_static.py` in polar#15075 uses `except OSError, ValueError:`
    (Python 3.14, PEP 758). The scan ran on Python 3.13, which rejects it. This is the case the
    tree-sitter fallback (PR #2) is for.

  The hand review read the added lines of all three files and found no rule pattern in them.
- port-labs/ocean#4154 sets `socket_timeout=None` on a redis-py client on purpose, with a comment.
  Redis clients are not in ADG008's documented list, so it is not counted as a miss. The same PR
  calls `redis.eval(...)` (Redis Lua `EVAL`), which ADG010 correctly leaves alone.

## Labels

[`labels.json`](labels.json) holds, for each PR, every finding with two labels and every missed
occurrence:

- `matches_rule_pattern`: does the finding match what the rule page says it reports, in code that
  runs? This label is the one precision uses.
- `reviewer_would_ask_for_change`: would a reviewer ask for a change? Recorded, not scored.
- `missed`: occurrences of a pattern from a rule page's "What it reports" section in added lines
  that adg did not report, with `certain` set to false where the labeller was unsure.

Every added line of every diff was read by hand. One labeller (Claude, the same model that wrote
the rules) did all the labelling, with no second rater, so there is no agreement figure and the
labels share the rules' blind spots.

## How the 20 PRs were chosen

The rule was fixed before any PR was scanned:

1. Search GitHub for public Python PRs created in November 2026, oldest first, up to 1,000 results
   per agent:
   - Copilot coding agent: `author:app/copilot-swe-agent`
   - Devin: `author:app/devin-ai-integration`
   - OpenAI Codex: body contains `chatgpt.com/codex/tasks`, author not a bot
   - Claude Code: body contains `Generated with [Claude Code]`
2. Skip a PR that was closed without being merged, a fork, a repository with fewer than 100 stars,
   and a repository already used (one PR per repository).
3. Take the diff from the merge base with the default branch to the PR head, and keep the PR only
   if it adds 20 to 400 lines in `.py` files.
4. Take the first 5 per agent. If November has fewer, continue with October, then September, then
   August 2026.

Two changes were made during selection, both before any of the PRs they added was scanned:

- Codex yielded 1 PR from August to November; most Codex PRs found were in repositories with fewer
  than 100 stars. The remaining 4 places went to Cursor background agents (body contains
  `cursor.com/agents`), selected by the same rule, which found 1 in November and 3 in October.
- The base is the merge base with the default branch, because the GitHub pull request API was not
  available to the script. For a PR opened against another branch this would include that
  branch's own changes. Each of the 20 diffs spans 1 to 6 commits, which fits a PR against the
  default branch, but the actual base branch of each PR was not checked.

Candidates examined per agent, from the selection log (not committed, 4,484 lines):

| Agent | Examined | Picked | Under 100 stars, fork or not found | Closed unmerged | Lines outside 20–400 | Repo already used | Bot author |
|---|---|---|---|---|---|---|---|
| Copilot | 1,545 | 5 | 1,196 | 276 | 67 | 1 | 0 |
| Devin | 449 | 5 | 331 | 9 | 6 | 98 | 0 |
| Codex | 305 | 1 | 288 | 14 | 0 | 0 | 2 |
| Claude Code | 241 | 5 | 218 | 11 | 4 | 3 | 0 |
| Cursor | 1,944 | 4 | 1,756 | 146 | 31 | 7 | 0 |

Star counts are as of 17 December 2026. "Merged" in `prs.json` is as of the search.

## The 20 PRs

Base and head commit SHAs for each are in [`prs.json`](prs.json).

| Agent | PR | Head SHA | Added .py lines | Findings |
|---|---|---|---|---|
| Copilot | https://github.com/mind-inria/mri-nufft/pull/410 | `2b32fa0` | 52 | 0 |
| Copilot | https://github.com/trezor/python-shamir-mnemonic/pull/62 | `0b0aff2` | 58 | 0 |
| Copilot | https://github.com/goldspanlabs/optopsy/pull/284 | `b755160` | 179 | 0 |
| Copilot | https://github.com/PyCQA/isort/pull/2697 | `4f22f7a` | 40 | 0 |
| Copilot | https://github.com/BlitzKraft/saythanks.io/pull/610 | `7bb8bec` | 60 | 0 |
| Devin | https://github.com/TracecatHQ/tracecat/pull/4049 | `2967af7` | 158 | 0 |
| Devin | https://github.com/airbytehq/airbyte/pull/90314 | `b19fa53` | 65 | 0 |
| Devin | https://github.com/BerriAI/litellm/pull/49580 | `3cfad35` | 175 | 0 |
| Devin | https://github.com/benadida/helios-server/pull/529 | `d3ca87b` | 398 | 0 |
| Devin | https://github.com/PrefectHQ/prefect/pull/23695 | `a45d08f` | 327 | 0 |
| Claude Code | https://github.com/martymcenroe/AssemblyZero/pull/4447 | `410954f` | 191 | 0 |
| Claude Code | https://github.com/future-agi/traceAI/pull/467 | `5b3fd28` | 213 | 0 |
| Claude Code | https://github.com/Dallinger/Dallinger/pull/10253 | `e821174` | 169 | 1 |
| Claude Code | https://github.com/kubeflow/pipelines/pull/15305 | `a517363` | 61 | 0 |
| Claude Code | https://github.com/ChiefGyk3D/Clouds-Against-Humanity/pull/373 | `780be86` | 143 | 0 |
| Cursor | https://github.com/Significant-Gravitas/AutoGPT/pull/16492 | `b6fa31d` | 155 | 0 |
| Cursor | https://github.com/Vigil-SOC/vigil/pull/1339 | `061d743` | 106 | 0 |
| Cursor | https://github.com/polarsource/polar/pull/15075 | `ecb1cd6` | 113 | 0 |
| Cursor | https://github.com/port-labs/ocean/pull/4154 | `701923e` | 112 | 0 |
| Codex | https://github.com/commit-check/commit-check/pull/673 | `f87c878` | 285 | 0 |
