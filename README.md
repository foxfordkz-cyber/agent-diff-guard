# agent-diff-guard

[![ci](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml)

A pull-request check for the bugs AI coding agents tend to write: swallowed exceptions, blocking
calls in `async def`, imports of packages that are not declared (or do not exist), SQL built with
f-strings, request input sent to an HTTP client or a system prompt, ORM queries in loops, calls and
retries with no timeout or stop, mutable shared state, dead or shadowed code, hard-coded keys, and
`pickle`/`eval`/unsafe YAML. It reads a unified diff, parses the
changed Python files with CPython's `ast`, and reports only on lines the diff adds. No network
calls, no LLM, and it never imports or runs the code it checks.

**Status: pass 2.** All twelve rules in [ARCHITECTURE_SPEC.md](ARCHITECTURE_SPEC.md) are built,
some narrower than the spec (each row below says how). Everything under
[Roadmap](#roadmap-not-built) is design only.

```console
$ adg scan --base origin/main
reports/api.py:1  ADG003 high     `reportlab_charts_pro` is not in the standard library, not a first-party package and not provided by any dependency declared in pyproject.toml, requirements*.txt or another manifest (possibly a hallucinated package).
reports/api.py:14  ADG004 high     SQL built from non-constant `team`: pass values as bound parameters (origin not traced).
reports/api.py:15  ADG002 high     `requests.get` blocks the event loop inside `async def team_report`: use an async client or `await asyncio.to_thread(...)`.
reports/api.py:15  ADG008 medium   `requests.get` has no `timeout=`, and requests never times out by default.
reports/api.py:19  ADG001 medium   `except Exception` swallows every error silently: log it, re-raise, or catch a narrower type.
reports/api.py:24  ADG011 medium   `build_summary` is annotated `-> dict[str, object]` but its body is empty, so it returns None: implement it or remove the placeholder.
findings: 6, files scanned: 1, gate: FAIL (fail-on: high)
```

(Real output on eval case `c18`; reproduce with
`adg scan --diff evals/diffs/18_c18-mixed-agent-endpoint.diff --root <fixture with the diff applied>`.)

## What works now

Each rule has a page in [docs/rules/](docs/rules/) with a real incident it relates to, bad and
good code, and what it misses. SARIF results link to that page (`helpUri`).

| ID | Rule | Reports | Does not report |
|---|---|---|---|
| ADG001 | silent-exception-swallow | `except:`, `except Exception`/`BaseException` (or a tuple holding one) whose body is only `pass`, `...`, `continue` or `break`; `contextlib.suppress(Exception)` with import aliases resolved. High for bare/`BaseException`, else medium. | Narrow types (`except KeyError: pass`); handlers that log, re-raise, return, assign or call anything. |
| ADG002 | blocking-io-in-async | Inside an `async def` body: `requests.*`, sync `httpx.*` functions, `urllib.request.urlopen`, `subprocess.run/call/check_*`, `os.system/popen`, `socket.create_connection`, `time.sleep` (low for `sleep(0)`), `open()` and `Path(...).read_text/...` (medium). Aliases (`import requests as rq`, `from subprocess import run as sh`) are resolved. | Awaited calls; functions passed to `asyncio.to_thread`; nested sync `def`s. **Not** blocking helpers called from the coroutine (no call graph yet). |
| ADG003 | unresolvable-import | Absolute imports whose top-level module is not stdlib, not in the repository (looked up next to the file and in every directory above it, so monorepos work) and not provided by a dependency declared in `pyproject.toml`, `setup.py` (parsed, not run), `setup.cfg`, `tox.ini`, `Pipfile`, `environment.yml`, requirements files or the file's own `# /// script` block. Names are compared per PEP 503 with a table of known mismatches (`yaml`→`PyYAML`, …). A dependency added in the same diff counts. High for an unknown name ("possibly a hallucinated package") and for a well-known package the module needs to load; medium when imported lazily; low in tests and when only the lockfile has it. | Relative and optional imports (`TYPE_CHECKING`, platform checks, a `try` that catches `ImportError`, `importorskip`); repositories with no manifest, or whose dependencies are computed. No PyPI lookup: a real package missing from the built-in list of well-known names is reported like an unknown one. |
| ADG004 | sql-injection-string-built-query | First argument of `.execute/.executemany/.executescript/.exec_driver_sql/.raw`, `sqlalchemy.text`, `pandas.read_sql*` that is an f-string, `%`-format, `.format()` or `+` splicing a non-constant value, directly or through the last `name = ...` above the call in the same function. High; medium when only a table or other name from an attribute or constant is spliced in (`{self.table}`), since a name cannot be a bound parameter. | Parameterised queries; literals, constants, local variables that only hold them, and numbers; text without any SQL word (`runner.execute(f"install {x}")`). **Not** `q += value` or values that flow through other calls. No request taint yet, so confidence is 0.6. |
| ADG005 | ssrf-unvalidated-url | In a request handler (FastAPI/Flask route, FastAPI dependency, Django view): a value from a handler parameter or the request object (`request.args`, `await request.json()`, …) that reaches the URL argument of `requests`/`httpx` functions, `requests.Session`/`httpx.Client`/`aiohttp.ClientSession`/`urllib3.PoolManager` methods or `urllib.request.urlopen/Request`, through f-strings, `+`, `join`, containers and calls. `pydantic.HttpUrl` is not a check. High, confidence 0.75; the message says when redirects are enabled and when the response goes back to the caller. | URLs whose literal prefix fixes the host (`f"https://api.example.com/{id}"`, a module constant `API = "https://…"`); relative paths on a client with a constant `base_url`; a URL whose `urlsplit/urlparse(u).hostname` or `httpx.URL(u).host` is checked against a module-level literal allowlist, before the call with a `raise`/`return` or around it; parameters typed `int`/`bool`/`UUID`/`Literal`/enum or injected with `Depends`. **Not** URLs that pass through module state or another function's parameters, `ipaddress` checks, or the spec's configurable validators. A validator in another function looks like any call, so its result stays tainted (a false positive). |
| ADG006 | hardcoded-secret | String literals of ≥ 16 characters and ≥ 3.5 bits/char entropy assigned to a name, keyword, dict key or `os.getenv`/`os.environ.get` default whose name matches `secret`, `token`, `api_key`, `password`, `private_key`, `access_key` or `client_secret`; keys with the shape of AWS, GitHub, GitLab, Slack, Anthropic, OpenAI, Stripe, Google, Hugging Face or npm, and private keys with a body, anywhere. Critical; in tests only a vendor's key is, the rest is medium. The value is blanked in the snippets of every rule and is not in the fingerprint. | Placeholders and values that say they are made up (`your-…`, `changeme`, `fake-…`, `${…}`), public keys (`phc_…`, `pk_live_…`), URLs and paths, names ending `_url/_path/_file/_name/_header/_field`, hash/digest names, words in tests. `.env` files are not scanned (only `.py`). |
| ADG007 | orm-query-in-loop | Inside a `for` loop or comprehension: a Django query (`Model.objects…` with `get/first/count/exists/…`, related `*_set` managers, a queryset iterated or passed to `list()` in the loop) or a SQLAlchemy session call (`execute/scalars/scalar/get/query`) that uses the loop variable or a value derived from it. High when a request handler loops over an unbounded `.all()`, else medium. | Queries batched with `__in=` / `.in_()`; queries that do not depend on the loop variable; loops over a literal of at most 5 items. **Not** lazy relationship access (`order.customer.name`), which needs model metadata. |
| ADG008 | unbounded-external-call | High: tenacity `@retry`, `Retrying`, `AsyncRetrying` without `stop=` or with `stop=stop_never`; `backoff.on_exception/on_predicate` without `max_tries`/`max_time`; a `while True` loop with an external call (HTTP, subprocess, socket, database or SDK client) inside a `try` whose handler swallows the error, with no attempt counter or clock deadline compared in the loop. Medium: `requests` functions and `Session` methods without `timeout=` or with `timeout=None`; `httpx` with an explicit `timeout=None`; `urllib.request.urlopen` without a timeout; `subprocess.run/call/check_call/check_output` without `timeout=`; `psycopg`/`psycopg2.connect` without `connect_timeout`. Diff rule, medium: the change removes an explicit `timeout=`, `connect_timeout=`, `stop=`, `max_tries=` or `max_time=` from a call that had it in the base version, even where the library has a default. | Calls that forward `**kwargs`; `httpx` with no timeout argument (5 s default); a DSN that is not a literal. **Not built:** the spec's LLM SDK client check (`OpenAI()`/`Anthropic()` without `timeout=`) and `max_retries` above 5. **Not** a timeout parameter whose default is `None` (`requests.get(url, timeout=timeout)` looks bounded). |
| ADG009 | mutable-default-or-shared-state | A mutable default (`[]`, `{}`, `set()`, `list()`, `dict()`, `defaultdict()`, `deque()`, …) on a line the diff adds: high when the function mutates or returns it, else medium. A request handler that writes module-level mutable state (`CACHE[k] = v`, `SEEN.add(x)`) or a `global` name: medium. | Defaults on signatures the diff does not touch; `None` and tuple defaults; FastAPI route and dependency defaults, which are copied per request. **Not** writes made through a helper function the handler calls. |
| ADG010 | unsafe-deserialization-or-eval | `pickle/dill/marshal/jsonpickle/shelve` loads, `pandas.read_pickle`, `yaml.load` without a safe loader (`FullLoader` counts as unsafe), `yaml.unsafe_load/full_load`, `eval/exec` of a non-literal, `torch.load(weights_only=False)`, `numpy.load(allow_pickle=True)`. High (origin not traced); medium for a YAML loader the project defines in another file. | `yaml.safe_load`, safe loaders and classes built on them, `ast.literal_eval`, `json.loads`, `eval("1 + 1")`, `pickle.loads(pickle.dumps(x))`, `exec` in `setup.py`; test code, except `yaml.load` without a loader. |
| ADG011 | dead-or-shadowed-code | A function or class defined again later in the same block (high when a stub replaces a real body, else medium); a function annotated to return a value whose body is empty; a method that replaces a working or abstract same-module base-class method with `raise NotImplementedError` (both medium); the first statement after `return`/`raise`/`continue`/`break`/`sys.exit()`, and the body of `if False:`/`while False:` (medium if it calls something, else low). | `@overload`, `@abstractmethod`, methods of `ABC`/`Protocol` classes, declarations under `TYPE_CHECKING`, property setters and `singledispatch`; functions a decorator registers (`@mcp.tool(...)`, `@app.get(...)`, but not Flask views); a `NotImplementedError` whose message explains the refusal; empty functions in tests; alternatives in `try`/`except` or `if`/`else`; `-> None` and `Optional` stubs; `yield` after `return` or `if False:`. **Not** code after an `if`/`else` whose branches both return (no control-flow graph). |
| ADG012 | prompt-injection-sink | Request input, HTTP response bodies or vector-store results (`similarity_search*`, `get_relevant_documents`) that reach `system=` of `*.messages.create/stream`, a `system`/`developer` message in `*.chat.completions.create/parse/stream` (inline or in a list assigned above the call), `instructions=` of `*.responses.create`, any `system_instruction=`, LangChain `SystemMessage` or a `("system", …)` tuple in `ChatPromptTemplate.from_messages`. High; critical when the same call passes `tools=`. Confidence 0.75. | Literals and module constants, values through `int()`/`len()` and the like, `Literal`/enum parameters, outside text in `user` messages. **Not** message lists built with `.append()`, tool or MCP `description=` strings, or the spec's configurable sources. Sinks are matched by call shape (`.messages.create`), not by client type. |

Shared behaviour:

- **Diff-scoped.** A finding is reported only when the code it points at overlaps a `+` line.
  Pre-existing problems in unchanged code are out of scope (eval case `c22`).
- **Suppression.** `# adg: ignore[ADG004] reason="column comes from an enum"` on the reported line, or
  alone on the line above it. Several rules are separated by commas. The reason is required: without
  one the comment does nothing. Suppressed findings do not count for the gate; they are listed in the
  text output and in `suppressed` of the JSON, and are left out of SARIF.
- **Test code** (`tests/`, `test_*.py`, `conftest.py`, …) is one severity level milder. ADG003 and
  ADG006 set their own levels there, and ADG010 mostly skips it (see the table).
- **Robust input.** `git diff` with renames, deletions, binary files, mode-only changes, quoted
  and non-ASCII paths, `\ No newline at end of file`, plain `diff -u`, CRLF input and Windows `\`
  separators. `adg scan --base` does not depend on the user's git config (`diff.noprefix`,
  `diff.mnemonicPrefix`, …), and `--root` can be a subdirectory. A hunk whose line count does not match its header is an error (exit 2), never a guess.
- **Taint (ADG005, ADG012).** [`taint.py`](src/agent_diff_guard/taint.py) follows values inside one
  function at a time: request-handler parameters and the request object are sources, and taint
  passes through assignments, f-strings, `+`, `.format()`, `join`, containers, attributes and any
  call that gets a tainted argument. It does not cross function boundaries or module state, and it
  is not yet used by ADG004/ADG010, which still report "origin not traced".
- **Base version (ADG008).** The pre-image is rebuilt from the post-image and the diff's hunks, so
  the removed-timeout check needs no git access.
- **Syntax errors** do not blind the whole file. When CPython's `ast` rejects a file (a
  half-written line, a missing colon, syntax newer than the running Python), the lines it reports
  are replaced with neutral code that keeps the line numbers and block structure, and the rest is
  parsed again. tree-sitter-python is used only to find where the broken statement ends and what a
  broken `def`/`class` header is called; the rules still run on `ast`. The file gets a
  `parse_issues` entry naming the skipped lines, findings in it lose 0.15 confidence, and a
  finding whose code includes a skipped line is dropped. A file that `ast` parses never goes
  through this path (tested on every eval post-image and this repository's sources). After an
  unterminated triple-quoted string nothing below it is checked. If a file still cannot be parsed,
  it is a `parse_issues` entry and the other files are still checked. So is a manifest that is not
  valid TOML, and a file nested too deeply for Python's own parser.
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

### GitHub Action

```yaml
name: agent-diff-guard
on: pull_request
permissions:
  contents: read
  security-events: write   # SARIF upload to code scanning
jobs:
  adg:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0   # the scan diffs against merge-base(base, HEAD)
      - uses: foxfordkz-cyber/agent-diff-guard@main
```

`@main` is the only ref that exists today; once a release is tagged, pin that tag or its commit
SHA instead. The action installs the scanner from its own ref into a separate virtualenv, runs
`adg scan --base <pull request base SHA>`, uploads the SARIF file to code scanning, and then fails
the step if there is a finding at or above `fail-on`. The upload happens before the gate, so the
alerts are visible on a failing run.

| Input | Default | |
|---|---|---|
| `base` | the pull request's base SHA | ref or SHA to diff against; required outside `pull_request` |
| `fail-on` | `high` | `critical`, `high`, `medium` or `low` |
| `upload-sarif` | `true` | set `false` for fork pull requests, whose token cannot write alerts |
| `category` | `agent-diff-guard` | code scanning category |
| `sarif-file` | `$RUNNER_TEMP/agent-diff-guard.sarif` | |
| `python-version` | `3.13` | set up with `actions/setup-python`, which also changes the job's default Python |

Outputs: `exit-code` (`0` or `1`, as the CLI) and `sarif-file`. A shallow checkout without the
merge base stops the step with an error that asks for `fetch-depth: 0`.
[`.github/workflows/adg.yml`](.github/workflows/adg.yml) runs this action (`uses: ./`) on this
repository's own pull requests.

### MCP server

So a coding agent can check its own diff before it commits or opens a pull request. Needs the
`mcp` extra (the official Python SDK, `mcp>=2.3,<3`):

```bash
pip install "agent-diff-guard[mcp] @ git+https://github.com/foxfordkz-cyber/agent-diff-guard"
adg mcp --allow-root ~/code    # stdio; --allow-root is repeatable
```

Client config (Claude Code, Claude Desktop and others that take `mcpServers`):

```json
{
  "mcpServers": {
    "agent-diff-guard": { "command": "adg", "args": ["mcp", "--allow-root", "/home/me/code"] }
  }
}
```

Tools, all read-only and local:

| Tool | Arguments | Returns |
|---|---|---|
| `scan_diff` | `repo_path`, and exactly one of `base_ref` (diff against `merge-base(base_ref, HEAD)`) or `diff_text` (a unified diff, at most 2,000,000 characters); `fail_on` (default `high`) | the same report as `adg scan --format json` |
| `explain_rule` | `rule_id` | what the rule reports and does not report, severity, CWE tags, docs link |
| `list_rules` | none | the rules this version implements |

`repo_path` must resolve (symlinks included) inside an allowed root: the `--allow-root`
directories, else `ADG_ALLOWED_ROOTS` (`:`-separated, `;` on Windows), else the directory the
server started in. `base_ref` must match `^[\w./@^~][\w./@^~-]{0,199}$` and contain no `..`;
git runs with a fixed argument list, never a shell. Paths inside a supplied diff must be relative
and stay inside `repo_path`. Arguments a tool does not declare are rejected, not ignored.

### LLM verifier (optional)

`adg scan --llm` sends the findings the rules are unsure about (spec section 8.1: medium severity
or above, and confidence from 0.30 to below 0.90, or below 0.97 for ADG005 and ADG012; ADG003 is
never sent) to a model, one finding per call, with the surrounding lines. The model can only answer for that finding:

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
| ADG005 | 2 | 0 | 0 | 1.00 | 1.00 |
| ADG006 | 3 | 0 | 0 | 1.00 | 1.00 |
| ADG007 | 3 | 0 | 0 | 1.00 | 1.00 |
| ADG008 | 6 | 1 | 0 | 0.86 | 1.00 |
| ADG009 | 5 | 0 | 0 | 1.00 | 1.00 |
| ADG010 | 6 | 0 | 0 | 1.00 | 1.00 |
| ADG011 | 3 | 0 | 0 | 1.00 | 1.00 |
| ADG012 | 2 | 0 | 0 | 1.00 | 1.00 |
| **all 12** | 46 | 1 | 0 | 0.98 | 1.00 |

- Clean and hard-negative cases with any finding: 0 of 7.
- The one false positive is ADG008 on `sync/job.py:11` in `c24`: `sh(["rsync", ...], check=True)`
  (`subprocess.run` imported as `sh`) has no timeout. The case was labelled before ADG008 covered
  subprocess calls. The rule reports it on purpose, since a hung `rsync` blocks the job, but the
  label was left as it is rather than edited to fit the rule, so it counts against precision.
- No labelled finding is missed, and no label belongs to an unbuilt rule any more.
- Matching is exact and one-to-one on `(rule_id, path, line)`.

**Read these numbers as a regression suite, not as accuracy.** The cases were written by the
same author as the rules, with the rules in mind, so a perfect score here says the rules do what
the spec says on 25 small synthetic PRs, nothing about real-world precision. The tests in
`tests/test_detectors.py` include, for each rule added in pass 2, a case the rule is known to miss,
marked `xfail(strict=True)` (a timeout parameter defaulting to `None`, a URL stored by one handler
and fetched by another, a system message added with `.append()`, …).

### Accuracy on real agent PRs

The only evaluation on code written by agents is [`evals/real/`](evals/real/): 20 public PRs
written by Copilot, Devin, Claude Code, Cursor and Codex, chosen by a rule fixed in advance, every
added line read and labelled by hand.

- adg reported 1 finding in 3,060 added Python lines, and it matched its rule's documented pattern:
  precision 1 of 1 (95% interval 0.21 to 1.00).
- Recall is 1 of 1 counting only the misses the labeller was sure of, and 1 of 9 counting 8
  uncertain ones (95% interval 0.02 to 0.44).
- 10 of the 12 rules had nothing to find in this sample.

These numbers are for commit `d290432`. The rules have changed since (see below), and the scan has not
been repeated.

With one finding the sample cannot tell a good detector from a lucky one. Labels, SHAs, the
selection rule and a script that re-runs the scan are in [`evals/real/`](evals/real/README.md).

### Precision on published packages

[`evals/corpus/`](evals/corpus/README.md) scans 76 pinned PyPI packages (6.3 million lines) as if one
pull request had added each of them, and scores a random sample of up to 10 findings per rule that was
labelled by hand. The labelled packages were chosen before anyone saw a finding in them.

| Findings in the last sample, `held_out` | |
|---|---|
| Correct: the message is true and its advice can be followed | 48 of 87 (0.55, 95% interval 0.45 to 0.65) |
| Correct, of those that would fail the default gate | 7 of 17 (0.41, 95% interval 0.22 to 0.64) |
| Worth a change in review | 14 of 87 |

It splits by rule: ADG001, ADG002, ADG008 and ADG009 were right 40 times of 40; ADG003 3 of 6, ADG004
2 of 10, ADG006 0 of 10, ADG007 0 of 1, ADG010 2 of 10 and ADG011 1 of 10. The false-positive classes this
sample showed have been fixed since (31 of its findings are gone, one of them a correct one), but
**the rules have not been measured on unseen code after those fixes**. Until they are, expect false
alarms from the second group, above all from ADG003 and ADG004, which can fail the gate.
`--fail-on critical` leaves only the hard-coded keys (ADG006) and prompt injection into calls with
tools (ADG012).

These packages are mature code written mostly by people, so the sample says nothing about recall, or
about how often agents make these mistakes. The labels come from one reader, an AI coding agent, and
nobody has checked them.

One check outside the eval set: `adg scan --base main` on this repository's own branches. On the
pass-1 branch it found a false-positive class the 25 cases did not have (`from conftest import ...`
in `tests/` reported as ADG003); sibling modules now count as first-party, with a regression test.
On the pass-2 branch it reports 0 findings in the 12 changed Python files.

How the dataset is built: [`evals/build_dataset.py`](evals/build_dataset.py) holds each case as a
pre-image and a post-image with `# expect: ADGxxx` markers. It commits both into a throw-away git
repository, records the real `git diff`, turns the markers into `(rule, path, line)` labels, and
writes `evals/dataset.json`, `evals/diffs/NN_<id>.diff` and the pre-image in
`evals/fixtures/<id>/`. `git apply` of each diff inside its fixture reproduces the post-image
byte for byte (checked in CI), and `--check` fails CI if any generated file drifts.

## Roadmap (not built)

None of this exists in the code yet; most of it is designed in
[ARCHITECTURE_SPEC.md](ARCHITECTURE_SPEC.md).

- Request taint for ADG004/ADG010 severity, and calls followed across functions in the same
  module (taint through helpers, a call graph for ADG002).
- The parts of pass-2 rules the spec has and the code does not: ADG008's LLM SDK client timeouts
  and `max_retries` check, ADG005's `ipaddress` sanitizer and configurable validators, ADG012's
  tool/MCP `description=` sinks and configurable untrusted sources.
- PyPI existence check for ADG003 (to separate "not declared" from "does not exist").

## Development

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q && ruff check . && mypy && python evals/build_dataset.py --check
```

The tests run the engine on real `git diff` output from temporary repositories; nothing is mocked.
CI runs on Python 3.11, 3.12 and 3.13 on Ubuntu, plus 3.13 on Windows.

## Releasing

The version lives in `src/agent_diff_guard/__init__.py`; `pyproject.toml` reads it from there.
[`.github/workflows/release.yml`](.github/workflows/release.yml) builds the sdist and wheel on every
pull request and installs the wheel on Ubuntu and Windows to run a scan. Pushing a tag `v<version>`
that matches the package version publishes to PyPI through
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/), which needs one step by the repository
owner before the first release: on PyPI, add a pending trusted publisher for project
`agent-diff-guard` with this repository, workflow `release.yml` and environment `pypi`. GitHub
creates the `pypi` environment on first use; adding required reviewers to it in the repository
settings makes each upload wait for a manual approval.
Move the changelog's "unreleased" heading to the release date before tagging.
