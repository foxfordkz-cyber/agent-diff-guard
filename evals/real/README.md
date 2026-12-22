# Real-world evaluation: 20 public PRs written by AI coding agents

This is the only evaluation of agent-diff-guard on code nobody wrote for it. The synthetic set in
[`evals/`](../) is a regression suite; the numbers below are the ones the top-level README calls
accuracy.

**Result, in one line:** on 20 real agent PRs (3,060 added Python lines) adg reported 1 finding,
and it matched its rule. The hand review found no other occurrence of a documented rule pattern
that it was sure of. One finding is far too few to say how accurate adg is; the intervals below
show how wide the uncertainty is.

## Numbers

Scan of commit `d290432` (PR #4, `feat/pass2-rules`) on Python 3.13.18. Reproduce with
`python evals/real/run.py --cache <dir>`. The rules have changed since then and the scan has not been
repeated, so these numbers do not describe the current code.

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
