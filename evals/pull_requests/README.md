# False alarms on 60 merged pull requests

`evals/releases/` measured the rules on whole releases, and the rules were then changed on that sample. This set
measures them on what the tool is made for: single pull requests, from projects that no earlier set used.

```bash
python evals/pull_requests/run.py                       # the numbers, from the labels alone
python evals/pull_requests/run.py --cache /tmp/adg-prs  # scan again first
```

The second command needs the GitHub command line tool `gh`, signed in. It takes about three minutes on a GitHub
runner, where the workflow `eval-releases` runs it. For the numbers before the repairs, scan with the older rules:
`git worktree add /tmp/before 33464fb`, then `PYTHONPATH=/tmp/before/src` in front of the command.

## Result

60 pull requests of 20 projects, 15,406 added lines of Python. [`prs.json`](prs.json) lists them,
[`labels.json`](labels.json) holds the judgement of every finding.

| | First scan, rules of `33464fb` | After the repairs |
|---|---|---|
| Findings | 14, in 7 pull requests | 7, in 4 |
| Right | 0 | 0 |
| Harmless | 7 | 7 |
| Wrong | 7 | 0 |
| **Not wrong** | **7 of 14 (0.50, 95% interval 0.27 to 0.73)** | 7 of 7 (0.65 to 1.00) |
| Pull requests stopped by the default gate | 2, both wrongly | 0 |

**Only the first column is a measurement on unseen code.** The rules were then changed because of these very findings,
so the second column shows that the repairs work and nothing more.

What was wrong:

- **5 findings, ADG011 in black.** `tests/data/cases/*.py` holds the input and the expected output of a formatter in
  one file, so every function is there twice. In sample input for tests only secrets are reported now.
- **1 finding, ADG003 in pip, high.** A vendored copy of urllib3 has an optional module for pyOpenSSL. Vendored copies
  are not held to the project's own manifest now.
- **1 finding, ADG003 in dask, high.** `tlz` is a module of toolz, which dask declares. It is in the table now.

The seven harmless ones: `subprocess` calls without a timeout in developer tools (4), test packages that only the
lockfile names (2), a mutable default that a test is about (1).

The repairs of this change, those for missed mistakes included, were also run on the two older samples. On the 25
packages of `held_out` (3.15 million lines) they add no finding and remove 41, all ADG003. On the 16 releases nothing
changes: 82 findings, all of them labelled.

## How the sample is chosen

Written and committed before the first scan. [`select_prs.py`](select_prs.py) applies it.

1. **Projects.** Four kinds: web, data, command line, async. For each kind a list of well-known projects, in a fixed
   order, none of them in `evals/real/`, `evals/corpus/` or `evals/releases/`. The first five that yield three pull
   requests are taken.
2. **Pull requests.** Of the 150 newest merged ones (merged before 2026-12-24), newest first, the first three that
   add at least 20 lines of Python outside test code and at most 2,000 in all, change at most 100 files, are not
   opened by a bot and have three different authors.
3. A project whose file list GitHub cuts off is skipped, because first-party packages could not be told from
   others.

Everything is read through the GitHub API. Nothing is cloned, installed or run.

## How findings are labelled

Every finding, from the code around it at the last commit of the pull request, with one line of reason:

- **right**: what the message says is true, and I would ask for the change in a review.
- **harmless**: what the message says is true, but the code is fine as it is.
- **wrong**: what the message says is not true of this code, or its advice cannot be followed.

## Limits

- 14 findings are few, and five of them are one cause in one pull request. The interval treats them as independent, so
  the real uncertainty is wider.
- These are reviewed and merged changes of mature projects. That nothing in them was worth a change says little about the
  first draft of an agent. Nobody looked for what the rules missed here; [`evals/mistakes/`](../mistakes/README.md) is
  about that.
- The list of candidate projects was written by the same AI agent that labelled the findings and made the repairs.
  Nobody has checked the labels.
- Two files of Home Assistant use syntax of Python 3.14 (`except A, B:`). On an older Python the scanner skips that one
  line in each and says so.
