# agent-diff-guard

[![ci](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml)

A pull-request check for the bugs AI coding agents tend to write: swallowed exceptions, blocking
calls in `async def`, imports of packages that are not declared (or do not exist), SQL built with
f-strings, hard-coded keys, and `pickle`/`eval`/unsafe YAML. It reads a unified diff, parses the
changed Python files with CPython's `ast`, and reports only on lines the diff adds. No network
calls, no LLM, and it never imports or runs the code it checks.

**Status: pass 1.** Six of the twelve rules in [ARCHITECTURE_SPEC.md](ARCHITECTURE_SPEC.md) are
built. Everything under [Roadmap](#roadmap-pass-2-not-built) is design only.

```console
$ adg scan --base origin/main
reports/api.py:1  ADG003 high     `reportlab_charts_pro` is not in the standard library, not a first-party package and not provided by any dependency declared in pyproject.toml or requirements*.txt (possibly a hallucinated package).
reports/api.py:14  ADG004 high     SQL built from non-constant `team`: pass values as bound parameters (origin not traced in this version).
reports/api.py:15  ADG002 high     `requests.get` blocks the event loop inside `async def team_report`: use an async client or `await asyncio.to_thread(...)`.
reports/api.py:19  ADG001 medium   `except Exception` swallows every error silently: log it, re-raise, or catch a narrower type.
findings: 4, files scanned: 1, gate: FAIL (fail-on: high)
```

(Real output on eval case `c18`; reproduce with
`adg scan --diff evals/diffs/18_c18-mixed-agent-endpoint.diff --root <fixture with the diff applied>`.)

## What works now

| ID | Rule | Reports (pass 1) | Does not report |
|---|---|---|---|
| ADG001 | silent-exception-swallow | `except:`, `except Exception`/`BaseException` (or a tuple holding one) whose body is only `pass`, `...`, `continue` or `break`; `contextlib.suppress(Exception)` with import aliases resolved. High for bare/`BaseException`, else medium. | Narrow types (`except KeyError: pass`); handlers that log, re-raise, return, assign or call anything. |
| ADG002 | blocking-io-in-async | Inside an `async def` body: `requests.*`, sync `httpx.*` functions, `urllib.request.urlopen`, `subprocess.run/call/check_*`, `os.system/popen`, `socket.create_connection`, `time.sleep` (low for `sleep(0)`), `open()` and `Path(...).read_text/...` (medium). Aliases (`import requests as rq`, `from subprocess import run as sh`) are resolved. | Awaited calls; functions passed to `asyncio.to_thread`; nested sync `def`s. **Not** blocking helpers called from the coroutine (no call graph yet). |
| ADG003 | unresolvable-import | Absolute imports whose top-level module is not stdlib (`sys.stdlib_module_names`), not a package in the repo (root or `src/`), and not provided by a dependency in `pyproject.toml` (`[project]`, optional deps, PEP 735 groups, Poetry) or `requirements*.txt`, using PEP 503 names and a table of known mismatches (`yaml`→`PyYAML`, `jwt`→`PyJWT`, …). A dependency added in the same diff counts. | Relative imports; `__future__`; imports under `if TYPE_CHECKING:` or in a `try` that catches `ImportError`; repositories with no manifest at all. No PyPI lookup, so "undeclared" and "does not exist" are not told apart. |
| ADG004 | sql-injection-string-built-query | First argument of `.execute/.executemany/.executescript/.exec_driver_sql/.raw`, `sqlalchemy.text`, `pandas.read_sql*` that is an f-string, `%`-format, `.format()` or `+` splicing a non-constant value, directly or through the last `name = ...` above the call in the same function. | Parameterised queries; f-strings of literals or module `UPPER_CASE` string constants. **Not** `q += value` or values that flow through other calls. No request taint yet, so every hit is severity high, confidence 0.6. |
| ADG006 | hardcoded-secret | String literals of ≥ 16 characters and ≥ 3.5 bits/char entropy assigned to a name, keyword, dict key or `os.getenv`/`os.environ.get` default whose name matches `secret|token|api_key|password|private_key|access_key|client_secret`; AWS/GitHub/Slack token prefixes and private-key headers anywhere. The value is redacted from snippets and fingerprints. | Placeholders (`your-…`, `changeme`, `${…}`, `<…>`), URLs and paths, names ending `_url/_path/_file/_name/_header/_field`, hash/digest names. `.env` files are not scanned (only `.py`). |
| ADG010 | unsafe-deserialization-or-eval | `pickle/dill/marshal/jsonpickle/shelve` loads, `pandas.read_pickle`, `yaml.load` without a safe loader (`FullLoader` counts as unsafe), `yaml.unsafe_load/full_load`, `eval/exec` of a non-literal, `torch.load(weights_only=False)`, `numpy.load(allow_pickle=True)`. Severity high (origin not traced). | `yaml.safe_load`, `yaml.load(..., Loader=SafeLoader/CSafeLoader/BaseLoader)`, `ast.literal_eval`, `json.loads`, `eval("1 + 1")`. |

Shared behaviour:

- **Diff-scoped.** A finding is reported only when the code it points at overlaps a `+` line.
  Pre-existing problems in unchanged code are out of scope (eval case `c22`).
- **Robust input.** `git diff` with renames, deletions, binary files, mode-only changes, quoted
  and non-ASCII paths, `\ No newline at end of file`, plain `diff -u`, CRLF input and Windows `\`
  separators. A hunk whose line count does not match its header is an error (exit 2), never a guess.
- **Syntax errors** in one file become a `parse_issues` entry; the other files are still checked.
- **Output**: text, JSON (`AuditReport`, a Pydantic v2 model; schema in
  [`schemas/audit_report.schema.json`](schemas/audit_report.schema.json)) or SARIF 2.1.0 for GitHub
  code scanning, with CWE tags, `security-severity`, 1-based code-point columns and a
  line-shift-stable fingerprint.

## Install and use

Python 3.11+. Not on PyPI yet:

```bash
pip install "git+https://github.com/foxfordkz-cyber/agent-diff-guard"
```

```bash
# What this branch changes: work tree vs. merge-base(origin/main, HEAD)
adg scan --base origin/main

# A diff file (or - for stdin); --root is where the post-image files are
git diff origin/main...HEAD > pr.diff
adg scan --diff pr.diff --format sarif --output adg.sarif

# Gate threshold: critical | high (default) | medium | low
adg scan --base origin/main --fail-on medium --format json
```

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one, `2` bad input (unparseable
diff, unknown ref). `--base` uses `git diff --merge-base`, so untracked files are not included.

In GitHub Actions (no packaged action yet; this calls the CLI):

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  adg:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v7
        with:
          python-version: "3.13"
      - run: pip install "git+https://github.com/foxfordkz-cyber/agent-diff-guard"
      - run: adg scan --base origin/${{ github.base_ref }} --format sarif --output adg.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: adg.sarif
          category: agent-diff-guard
```

### LLM verifier (optional)

`adg scan --llm` sends the findings the rules are unsure about (spec section 8.1: medium severity
or above and confidence from 0.30 to below 0.90; in this version that is ADG004) to a model, one
finding per call, with the surrounding lines. The model can only answer for that finding:

- `confirmed` or `uncertain`: the finding stays as it was.
- `rejected`: the finding stays in the report at severity `info`, so it no longer fails the gate.

It cannot add a finding, raise a severity or change any finding it was not asked about. Verdicts
for other fingerprints, malformed entries and extra issues are dropped and counted in
`verification.dropped_verdicts`.

```bash
pip install "agent-diff-guard[llm] @ git+https://github.com/foxfordkz-cyber/agent-diff-guard"
export ADG_LLM_PROVIDER=anthropic          # or "mock": fixed answers, no network, for CI
export ADG_LLM_PRICE_INPUT_PER_MTOK=...    # USD per million tokens, from the provider's price list
export ADG_LLM_PRICE_OUTPUT_PER_MTOK=...
adg scan --base origin/main --llm --llm-max-cost-usd 0.05
```

The budget is a hard stop. Before each call the verifier reserves the exact input tokens (from the
provider's token-counting endpoint) plus the call's `max_tokens`, and makes the call only if the
whole reservation fits in what is left of `--llm-max-tokens` (default 6,000 + 25 per added line,
at most 80,000), `--llm-max-cost-usd` and `--llm-max-calls` (default 8). A failed call is charged
its full reservation. Findings that did not fit stay as the rules reported them and are listed as
`unverified`. Prices are never built in: a cost cap without the two price variables is an error.

The Anthropic adapter uses `claude-opus-5-5` by default (`ADG_LLM_MODEL` to change it,
`ADG_LLM_MAX_OUTPUT_TOKENS` for the per-call cap, default 2,048, which includes thinking tokens).
Credentials come from the Anthropic SDK (`ANTHROPIC_API_KEY`, or a profile from `ant auth login`).
String literals that look like secrets, and every literal on a line with an ADG006 finding, are
replaced with `<REDACTED len=N>` before anything is sent, and the code is wrapped in
`<untrusted_code>` with an instruction to ignore what it says.

## Evaluation

`adg eval evals/dataset.json` on the 25 cases in [`evals/`](evals/), output of this commit:

| Rule | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| ADG001 | 4 | 0 | 0 | 1.00 | 1.00 |
| ADG002 | 5 | 0 | 0 | 1.00 | 1.00 |
| ADG003 | 4 | 0 | 0 | 1.00 | 1.00 |
| ADG004 | 3 | 0 | 0 | 1.00 | 1.00 |
| ADG006 | 3 | 0 | 0 | 1.00 | 1.00 |
| ADG010 | 6 | 0 | 0 | 1.00 | 1.00 |
| **all 6** | 25 | 0 | 0 | 1.00 | 1.00 |

- Clean and hard-negative cases with any finding: 0 of 7.
- The other 21 labelled findings belong to rules that are not built (ADG005 2, ADG007 3,
  ADG008 6, ADG009 5, ADG011 3, ADG012 2). They are left out of the table, not counted as misses.
- Matching is exact and one-to-one on `(rule_id, path, line)`.

**Read these numbers as a regression suite, not as accuracy.** The cases were written by the
same author as the rules, with the rules in mind, so a perfect score here says the rules do what
the spec says on 25 small synthetic PRs, nothing about real-world precision. The tests in
`tests/test_detectors.py` include cases the rules are known to miss (a blocking helper one call
away, `q += user_input`). A held-out set of real agent PRs is the next thing the numbers need.

One check outside the eval set: running `adg scan --base main` on this repository's own pass-1
branch found a false-positive class the 25 cases did not have (`from conftest import ...` in
`tests/` reported as ADG003). Sibling modules now count as first-party, with a regression test.
The one remaining finding outside `evals/` is ADG006 on a deliberately secret-looking literal in
`tests/test_detectors.py`, which the rule is specified to report.

How the dataset is built: [`evals/build_dataset.py`](evals/build_dataset.py) holds each case as a
pre-image and a post-image with `# expect: ADGxxx` markers. It commits both into a throw-away git
repository, records the real `git diff`, turns the markers into `(rule, path, line)` labels, and
writes `evals/dataset.json`, `evals/diffs/NN_<id>.diff` and the pre-image in
`evals/fixtures/<id>/`. `git apply` of each diff inside its fixture reproduces the post-image
byte for byte (checked in CI), and `--check` fails CI if any generated file drifts.

## Roadmap: pass 2 (not built)

None of this exists in the code yet; it is designed in [ARCHITECTURE_SPEC.md](ARCHITECTURE_SPEC.md).

- The other six rules: ADG005 SSRF, ADG007 ORM query in a loop, ADG008 unbounded external call,
  ADG009 mutable default / shared request state, ADG011 dead or shadowed code, ADG012
  prompt-injection sink.
- Intra-procedural request taint (so ADG004/ADG010 can tell "request parameter" from "unknown"),
  and a same-module call graph for ADG002.
- tree-sitter fallback for files that do not parse.
- PyPI existence check for ADG003 (to separate "not declared" from "does not exist").
- MCP server (`mcp>=2.3,<3`) so an agent can audit its own diff before opening a PR.
- A packaged GitHub Action and a PyPI release.

## Development

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q && ruff check . && mypy && python evals/build_dataset.py --check
```

The tests run the engine on real `git diff` output from temporary repositories; nothing is mocked.
CI runs on Python 3.11, 3.12 and 3.13 on Ubuntu, plus 3.13 on Windows.
