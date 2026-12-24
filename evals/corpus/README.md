# Precision on published packages

Which findings would a reader call wrong? The scan treats each package as if one pull request had added
all of it, takes a random sample of the findings, up to 10 per rule, and compares it with labels
made by reading the code.

```bash
python evals/corpus/run.py --cache /tmp/adg-corpus                      # held_out, the last sample
python evals/corpus/run.py --cache /tmp/adg-corpus --set first_check
python evals/corpus/run.py --cache /tmp/adg-corpus --set development    # no labels, only counts
```

The script downloads the source distributions listed in `packages.json` from PyPI, checks their SHA-256,
and unpacks only Python files and manifests. Nothing is installed or run.

## Three sets

| Set | Packages | Lines | Used for |
|---|---|---|---|
| `development` | 26 | 1.3 million | The rules were tuned on it, so its precision would be flattering and is not given. |
| `first_check` | 25 | 1.9 million | First measurement on unseen code. Its errors were then corrected. |
| `held_out` | 25 | 3.2 million | Second measurement on unseen code, after those corrections. Its errors were then corrected too. |

The packages of `first_check` and `held_out` were chosen by name, before the first scan of them.

## Results

Correct findings of those that could be judged, **as labelled**, which is before the corrections that
the sample led to:

| Rule | `first_check` | `held_out` |
|---|---|---|
| ADG001 | 10 of 10 | 10 of 10 |
| ADG002 | 10 of 10 | 10 of 10 |
| ADG003 | 2 of 8 | 3 of 6 |
| ADG004 | 3 of 10 | 2 of 10 |
| ADG006 | 0 of 10 | 0 of 10 |
| ADG007 | no findings | 0 of 1 |
| ADG008 | 8 of 10 | 10 of 10 |
| ADG009 | 9 of 10 | 10 of 10 |
| ADG010 | 4 of 10 | 2 of 10 |
| ADG011 | 0 of 10 | 1 of 10 |
| **all** | 46 of 88 (0.52) | 48 of 87 (0.55, 95% interval 0.45 to 0.65) |
| high or critical | 8 of 25 (0.32) | 7 of 17 (0.41, 95% interval 0.22 to 0.64) |
| worth a change in review | 19 of 88 | 14 of 87 |

ADG005 and ADG012 found nothing: these packages hold few web handlers and prompts.

The script also prints the same scores for the labelled findings that the current code still reports
(`held_out`: 47 of 56). **That is not a precision estimate**: the findings that are gone are the
ones the corrections were written for. The estimate on a set nobody had seen is in
[`evals/releases/`](../releases/README.md).

## Labels

`labels.json` holds each finding with `correct`, `worth_changing` and, for wrong ones, the reason.

- `correct`: what the message says is true of this code, and its advice can be followed. A made-up value
  in a test is not a credential; code that only a test of it runs is not a risk.
- `worth_changing`: the labeller would ask for the change in a review of new code.
- `null`: the source distribution is not enough to tell, usually because the repository's requirement
  files are not in it (2 findings in `first_check`, 4 in `held_out`).

## Limits

- One reader labelled everything, an AI coding agent, and nobody has checked it.
- Up to 10 findings per rule, whatever the rule's share of all findings: "all" is an average over rules,
  not the share of correct lines in a report.
- The packages are mature and mostly written by people. This measures false alarms, not what the rules miss,
  and not how often agents make these mistakes.
- A finding is matched by package, path and line of a pinned version, so labels stay valid until the
  pins change.
