# Precision on releases nobody had scanned

The rules were corrected after the samples in [`evals/corpus/`](../corpus/README.md) and had not been
measured on new code since. This set measures them again, on 16 release diffs of public projects.

```bash
python evals/releases/scan_releases.py --cache /tmp/adg-releases
```

The script fetches the two recorded commits of each project from GitHub (only Python files and manifests are
written to disk), scans the diff between them and compares the findings with [`labels.json`](labels.json).
Nothing of the scanned projects is installed or run. It takes about three minutes on a GitHub runner, where the
workflow `eval-releases` runs it.

## Result

122,820 added lines of Python, 113 findings, all labelled:

| | First scan, rules of `6d9cd81` | After the two fixes below |
|---|---|---|
| Findings | 113 | 82 |
| Real | 22 | 22 |
| Harmless | 56 | 56 |
| Wrong | 35 | 4 |
| **Not wrong** | **78 of 113 (0.69, 95% interval 0.60 to 0.77)** | 78 of 82 (0.95) |
| Real, of all | 22 of 113 (0.19, 95% interval 0.13 to 0.28) | 22 of 82 (0.27) |
| Not wrong, of those that fail the default gate | 29 of 62 (0.47, 95% interval 0.35 to 0.59) | 29 of 31 (0.94) |

**Only the first column is a measurement on unseen code.** The rules were then changed on this very sample, so the
second column shows that the fixes work, not how often the tool is wrong on your code. That needs another new
sample.

| Rule | Real | Harmless | Wrong | Wrong after the fixes |
|---|---|---|---|---|
| ADG001 | 10 | 19 | 0 | 0 |
| ADG003 | 5 | 19 | 32 | 1 |
| ADG004 | 0 | 1 | 0 | 0 |
| ADG006 | 1 | 0 | 2 | 2 |
| ADG007 | 1 | 0 | 1 | 1 |
| ADG008 | 3 | 6 | 0 | 0 |
| ADG009 | 0 | 9 | 0 | 0 |
| ADG010 | 1 | 2 | 0 | 0 |
| ADG011 | 1 | 0 | 0 | 0 |

ADG002, ADG005 and ADG012 found nothing.

## What was wrong, and what was fixed

- **Fixed, 22 findings, all in pandas-ai.** `extensions/` is a directory of the repository, but its first Python
  file lies more than three directories down, where the search for first-party packages stopped. It now goes
  five down.
- **Fixed, 9 findings in 3 projects.** The module has another name than its distribution: `agents`
  (openai-agents), `django_filters` (django-filter), `pynvml` (nvidia-ml-py), `zxingcpp` (zxing-cpp). The first three
  are in the table now. Names that differ only in separators are treated as the same.
- **Left, 4 findings, one each:** a component package that dash builds itself, a made-up token in a test of
  sentry, a public web key in yt-dlp, and ADG007 on a loop that writes rows, where its advice is about
  reading them.

Half of all findings are harmless, and most of those are of three kinds: a broad `except` around drawing
or clean-up code (ADG001), a package that only the lockfile has, imported by a test (ADG003, low), and a mutable
default that is only read (ADG009).

## Findings on deleted lines

Until this sample a change that only deletes lines was not checked at all. A finding on unchanged code is now
reported when the change deletes a line in the same call or function and the base version did not have the
finding. The first version of this added 2 findings on the 16 releases, both wrong and both in Zappa: one had moved
into a nested function, the other stood next to a new copy of the same call. After correcting that it adds none,
so the 82 findings above are also those of the current code. These releases hold no case that the new check should
report: that it finds one is shown only by tests, in `tests/test_detectors.py`.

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

## Limits

- One reader labelled everything, an AI coding agent, and nobody has checked it. The line between real and
  harmless is a judgement; the line between those two and wrong is mostly a fact about the project.
- Findings come in clusters: 22 of the 35 wrong ones are one directory of one project, and 18 of the 29 for ADG001
  are one file of sqlmap. The intervals treat findings as independent, so the real uncertainty is wider. Without
  pandas-ai the first scan is 71 of 84 not wrong (0.85).
- The most starred projects of a topic are not typical code, and a release is larger than a pull request. Who or what
  wrote the lines is not known.
- This measures false alarms. Nobody looked for what the rules missed in these diffs.
- [`selection.log`](selection.log) lists every repository that was considered, and why it was skipped.
