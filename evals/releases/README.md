# Precision on releases nobody had scanned

The rules were corrected after the samples in [`evals/corpus/`](../corpus/README.md) and have not been
measured on new code since. This set measures them again.

## How the sample is chosen

Written and committed before the first scan. [`select_releases.py`](select_releases.py) applies it, so no
repository is picked by hand.

1. **Kinds of project.** Twelve GitHub topics, in this order: `django`, `flask`, `fastapi`, `cli`, `llm`,
   `machine-learning`, `database`, `security`, `web-scraping`, `devops`, `bot`, `testing`.
2. **Candidates.** For each topic, public repositories whose main language is Python, not archived and not
   forks, most stars first (GitHub search, first 50).
3. **New code only.** A repository is skipped when it is in `evals/real/prs.json`, when it is the
   repository of a package in `evals/corpus/packages.json` (all three sets; the links on the package's PyPI
   page tell which), or when an earlier topic took it.
4. **The diff.** The head is the newest published release that is not a draft or a pre-release. The base is the
   merge base of the head and the newest earlier release for which the diff adds at least 1,000 lines
   in `.py` files, looking back at most 15 releases. This is what `adg scan --base <earlier release>` compares.
   The repository is skipped when no such release exists or the diff adds more than 40,000 lines.
5. **Size.** The first two repositories of each topic that pass: 24 releases.

The commits of head and base are written to `releases.json` before the scan.

One change to this rule, made before the first scan and committed separately: the selection took too long, so it
was stopped after the eighth topic (`security`). The sample is 16 releases of 8 kinds; `web-scraping`, `devops`,
`bot` and `testing` are not in it.

## How findings are labelled

Every finding, or 150 drawn at random over all findings with seed 20261224 if there are more. Each gets one
label and one line of reason, from the code around it at the head commit:

- **real**: what the message says is true, and I would ask for the change in a review.
- **harmless**: what the message says is true, but the code is fine as it is.
- **wrong**: what the message says is not true of this code, or its advice cannot be followed.

Precision is (real + harmless) / all, the same question as `correct` in `evals/corpus/`; the share of real ones
is given next to it. The draw is over all findings and not per rule, so it is the share a reader of a report
meets.
