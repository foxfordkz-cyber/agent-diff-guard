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
