# 25 mistakes an agent makes

[`mistakes.toml`](mistakes.toml) holds 25 small changes to Python projects, each with one mistake on a marked line. They
measure what the rules miss.

They were written by an AI coding agent that was given the kinds of mistake in plain words and was told not to open
this repository, its documentation or any checker. They were committed before the first scan. The tool has twelve
rules, so the kinds are put into five groups of five: hidden errors, waiting, packages and secrets, outside text,
shared state and queries.

A mistake counts as found when the rule for its kind reports the marked statement.

```bash
python evals/mistakes/run.py
```

## Result

| Group | Found by the rules of `33464fb` | After the repairs |
|---|---|---|
| hidden errors, dead code (ADG001, ADG011) | 2 of 5 | 2 of 5 |
| waiting (ADG002, ADG008) | 3 of 5 | 3 of 5 |
| packages and secrets (ADG003, ADG006) | 3 of 5 | 5 of 5 |
| outside text (ADG004, ADG005, ADG010, ADG012) | 3 of 5 | 4 of 5 |
| shared state and queries (ADG007, ADG009) | 2 of 5 | 4 of 5 |
| **all** | **13 of 25 (0.52, 95% interval 0.33 to 0.70)** | 18 of 25 (0.72) |

**Only the first column is a measurement.** The repairs were made for five of these very mistakes. For the first column:
`git worktree add /tmp/before 33464fb`, then `PYTHONPATH=/tmp/before/src python evals/mistakes/run.py`.

Repaired: a key written into a header and one named `..._SIGNING_KEY` (ADG006), a FastAPI dependency and a Django view
that another file registers (ADG009, ADG005), and a query through a related manager with a name of its own (ADG007).

Still missed:

| Mistake | Why |
|---|---|
| `stock-import-skips-bad-rows` | It catches three narrow exception types. ADG001 leaves those alone on purpose. |
| `broadcast-results-discarded` | `asyncio.gather(..., return_exceptions=True)` whose result nobody reads is not looked at. |
| `erasure-keeps-the-files` | Only a comment says that `return len(keys)` is a placeholder. |
| `crm-client-without-timeout` | A client kept on `self` is not followed, and its `**kwargs` could carry a timeout. |
| `report-polling-never-ends` | Only loops that go on after an error are reported, not those that wait for a status. |
| `ticket-text-in-system-prompt` | The text comes from a database row, and nothing in the file says who wrote it. |
| `statement-builder-keeps-account` | An attribute set on a shared object is not looked at, only dicts, lists and globals. |

## Limits

25 cases written by one AI agent show which forms are missed. They do not tell how often agents make them.
