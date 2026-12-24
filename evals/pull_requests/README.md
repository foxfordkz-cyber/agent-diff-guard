# False alarms on 60 merged pull requests

`evals/releases/` measured the rules on whole releases, and the rules were then changed on that sample. This set
measures them on what the tool is made for: single pull requests, from projects that no earlier set used.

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
