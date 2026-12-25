# agent-diff-guard

[![ci](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/foxfordkz-cyber/agent-diff-guard/actions/workflows/ci.yml)

Checks the Python lines a pull request adds for bugs AI coding agents tend to write, and fails CI on the
serious ones: SQL built from f-strings, swallowed exceptions, blocking calls in `async` code, calls with
no timeout, packages nobody declared, hard-coded keys. It uses no LLM and never runs the code it checks.

![Output of adg demo. A pull request adds a FastAPI route of nine lines, and adg scan reports four findings in it: SQL built from the request parameter team (high), requests.post blocking the event loop (high), the same call without a timeout (medium), and an except Exception that hides every error (medium). The gate fails and the exit code is 1.](docs/demo.svg)

That example is made up. This is a real pull request, written with Claude Code and merged,
[Dallinger 10253](https://github.com/Dallinger/Dallinger/blob/e821174c31d19d5518fd112eef4996a7fee17d74/dallinger/constraints.py#L437):

```console
$ adg scan --base abc67abda0cedba47aaa151a5c3cd6bdb8d828e6
dallinger/constraints.py:437  ADG008 medium   `subprocess.check_output` has no `timeout=`, so a child process that hangs blocks the caller forever.
findings: 1, files scanned: 4, gate: WARN (fail-on: high)
```

## Try it on your branch

With [uv](https://docs.astral.sh/uv/getting-started/installation/), in your repository. Nothing is added to your project:

```bash
uvx --from git+https://github.com/foxfordkz-cyber/agent-diff-guard adg scan --base origin/main
```

If your default branch is not `main`, put its name there. `adg demo` in place of `adg scan --base origin/main`
prints the picture above without any code of yours.
Without uv, on Python 3.11 or newer: `pip install "git+https://github.com/foxfordkz-cyber/agent-diff-guard"`,
then `adg scan --base origin/main`.

**Do not run `pip install agent-diff-guard`.** On PyPI that name belongs to another project.

## Run it on every pull request

```yaml
# .github/workflows/adg.yml
name: agent-diff-guard
on: pull_request
permissions:
  contents: read
jobs:
  adg:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: foxfordkz-cyber/agent-diff-guard@main
        with:
          upload-sarif: false
```

The findings are in the job's log. To see them on the lines of the pull request, use the
[version with code scanning](#github-action).

## Before you rely on it

- **Expect false alarms.** On 60 merged pull requests of 20 well-known projects that the rules had not seen, 7 of 14
  findings were wrong and the other 7 not worth a change. Two pull requests would have been stopped, both wrongly.
  On 16 releases, 35 of 113 findings were wrong. The causes are fixed since, but not measured on new code:
  [numbers and method](#evaluation).
- **Expect misses.** Of 25 mistakes written by an agent that did not know the rules, 13 were found. Repairs made for these
  very mistakes bring it to 18 of 25, which is not a measurement: [what is still missed](evals/mistakes/README.md#result).
- **It is not a proof.** It reads one function at a time and only what the diff changes, in `.py`
  files only: [what it does not do](#what-it-does-not-do).
- A finding you accept is switched off on its line, with a reason: [usage](#usage).

## Usage

`adg` reads a unified diff, parses the changed Python files with CPython's `ast`, and reports only on lines
the diff adds and on code whose protection it deletes. It never imports or runs the code it checks. A scan is deterministic and local: no network
and no LLM, unless you turn on the [optional verifier](#llm-verifier).

```bash
# What this branch changes: work tree vs. merge-base(origin/main, HEAD)
adg scan --base origin/main

# A diff file (or - for stdin); --root holds the files as they are after the diff
git diff origin/main...HEAD > pr.diff
adg scan --diff pr.diff --format sarif --output adg.sarif

# Gate threshold: critical | high (default) | medium | low
adg scan --base origin/main --fail-on medium --format json
```

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one, or a changed Python file that could
not be analysed, `2` bad input (unparseable diff, unknown ref).

To accept a finding, say why on the reported line, or alone on the line above it:

```python
db.execute(f"SELECT * FROM {table}")  # adg: ignore[ADG004] reason="table comes from an enum"
```

Several rules are separated by commas. Without a reason the comment does nothing. A suppressed finding
does not count for the gate, but it stays in the text output and in `suppressed` of the JSON; SARIF
leaves it out.

The same scan also runs as a [GitHub Action](#github-action) on every pull request, and as an
[MCP server](#mcp-server) that an agent calls on its own diff before it opens one.

## Rules

Each rule has a page in [docs/rules/](docs/rules/) with a real incident it relates to, bad and good
code, and known misses. SARIF results link to it. The design, including the parts that are not built,
is in [ARCHITECTURE_SPEC.md](ARCHITECTURE_SPEC.md).

| ID | Rule | Reports | Does not report |
|---|---|---|---|
| ADG001 | silent-exception-swallow | `except:`, `except Exception`/`BaseException` (or a tuple holding one) whose body is only `pass`, `...`, `continue` or `break`; `contextlib.suppress(Exception)` with import aliases resolved. High for bare/`BaseException`, else medium. | Narrow types (`except KeyError: pass`); handlers that log, re-raise, return, assign or call anything. |
| ADG002 | blocking-io-in-async | Inside an `async def` body: `requests.*`, sync `httpx.*` functions, `urllib.request.urlopen`, `subprocess.run/call/check_*`, `os.system/popen`, `socket.create_connection`, `time.sleep` (low for `sleep(0)`), `open()` and `Path(...).read_text/...` (medium). Aliases (`import requests as rq`, `from subprocess import run as sh`) are resolved. | Awaited calls; functions passed to `asyncio.to_thread`; nested sync `def`s. **Not** blocking helpers called from the coroutine (no call graph yet). |
| ADG003 | unresolvable-import | Absolute imports whose top-level module is not stdlib, not in the repository (looked up next to the file and in every directory above it, so monorepos work) and not provided by a dependency declared in `pyproject.toml`, `setup.py` (parsed, not run), `setup.cfg`, `tox.ini`, `Pipfile`, `environment.yml`, requirements files or the file's own `# /// script` block. Names are compared per PEP 503 with a table of known mismatches (`yaml`→`PyYAML`, …). A dependency added in the same diff counts. High for an unknown name ("possibly a hallucinated package") and for a well-known package the module needs to load; medium when imported lazily; low in tests and when only the lockfile has it. | Relative and optional imports (`TYPE_CHECKING`, platform checks, a `try` that catches `ImportError`, `importorskip`); repositories with no manifest, or whose dependencies are computed. No PyPI lookup: a real package missing from the built-in list of well-known names is reported like an unknown one. |
| ADG004 | sql-injection-string-built-query | First argument of `.execute/.executemany/.executescript/.exec_driver_sql/.raw`, `sqlalchemy.text`, `pandas.read_sql*` that is an f-string, `%`-format, `.format()` or `+` splicing a non-constant value, directly or through the last `name = ...` above the call in the same function. High; medium when only a table or other name from an attribute or constant is spliced in (`{self.table}`), since a name cannot be a bound parameter. | Parameterised queries; literals, constants, local variables that only hold them, and numbers; text without any SQL word (`runner.execute(f"install {x}")`). **Not** `q += value` or values that flow through other calls. No request taint yet, so confidence is 0.6. |
| ADG005 | ssrf-unvalidated-url | In a request handler (FastAPI/Flask route, FastAPI dependency, Django view): a value from a handler parameter or the request object (`request.args`, `await request.json()`, …) that reaches the URL argument of `requests`/`httpx` functions, `requests.Session`/`httpx.Client`/`aiohttp.ClientSession`/`urllib3.PoolManager` methods or `urllib.request.urlopen/Request`, through f-strings, `+`, `join`, containers and calls. `pydantic.HttpUrl` is not a check. High, confidence 0.75; the message says when redirects are enabled and when the response goes back to the caller. | URLs whose literal prefix fixes the host (`f"https://api.example.com/{id}"`, a module constant `API = "https://…"`); relative paths on a client with a constant `base_url`; a URL whose `urlsplit/urlparse(u).hostname` or `httpx.URL(u).host` is checked against a module-level literal allowlist, before the call with a `raise`/`return` or around it; parameters typed `int`/`bool`/`UUID`/`Literal`/enum or injected with `Depends`. **Not** URLs that pass through module state or another function's parameters, `ipaddress` checks, or the spec's configurable validators. A validator in another function looks like any call, so its result stays tainted (a false positive). |
| ADG006 | hardcoded-secret | String literals of ≥ 16 characters and ≥ 3.5 bits/char entropy assigned to a name, keyword, dict key, item (`headers["X-Api-Key"] = …`) or `os.getenv`/`os.environ.get` default whose name matches `secret`, `token`, `api_key`, `password`, `private_key`, `access_key`, `signing_key`, `encryption_key` or `client_secret`; keys with the shape of AWS, GitHub, GitLab, Slack, Anthropic, OpenAI, Stripe, Google, Hugging Face or npm, and private keys with a body, anywhere. Critical; in tests only a vendor's key is, the rest is medium. The value is blanked in the snippets of every rule and is not in the fingerprint. | Placeholders and values that say they are made up (`your-…`, `changeme`, `fake-…`, `${…}`), public keys (`phc_…`, `pk_live_…`), URLs and paths, names ending `_url/_path/_file/_name/_header/_field`, hash/digest names, words in tests. `.env` files are not scanned (only `.py`). |
| ADG007 | orm-query-in-loop | Inside a `for` loop or comprehension: a Django query (`Model.objects…` with `get/first/count/exists/…`, related `*_set` managers, `row.<name>.filter(…)…` and the like on a row of a `Model.objects…` loop, a queryset iterated or passed to `list()` in the loop) or a SQLAlchemy session call (`execute/scalars/scalar/get/query`) that uses the loop variable or a value derived from it. High when a request handler loops over an unbounded `.all()`, else medium. | Queries batched with `__in=` / `.in_()`; queries that do not depend on the loop variable; loops over a literal of at most 5 items. **Not** lazy relationship access (`order.customer.name`), which needs model metadata. |
| ADG008 | unbounded-external-call | High: tenacity `@retry`, `Retrying`, `AsyncRetrying` without `stop=` or with `stop=stop_never`; `backoff.on_exception/on_predicate` without `max_tries`/`max_time`; a `while True` loop with an external call (HTTP, subprocess, socket, database or SDK client) inside a `try` whose handler swallows the error, with no attempt counter or clock deadline compared in the loop. Medium: `requests` functions and `Session` methods without `timeout=` or with `timeout=None`; `httpx` with an explicit `timeout=None`; `urllib.request.urlopen` without a timeout; `subprocess.run/call/check_call/check_output` without `timeout=`; `psycopg`/`psycopg2.connect` without `connect_timeout`. Diff rule, medium: the change removes an explicit `timeout=`, `connect_timeout=`, `stop=`, `max_tries=` or `max_time=` from a call that had it in the base version, even where the library has a default. | Calls that forward `**kwargs`; `httpx` with no timeout argument (5 s default); a DSN that is not a literal. **Not built:** the spec's LLM SDK client check (`OpenAI()`/`Anthropic()` without `timeout=`) and `max_retries` above 5. **Not** a timeout parameter whose default is `None` (`requests.get(url, timeout=timeout)` looks bounded). |
| ADG009 | mutable-default-or-shared-state | A mutable default (`[]`, `{}`, `set()`, `list()`, `dict()`, `defaultdict()`, `deque()`, …) on a line the diff adds: high when the function mutates or returns it, else medium. A request handler that writes module-level mutable state (`CACHE[k] = v`, `SEEN.add(x)`) or a `global` name: medium. | Defaults on signatures the diff does not touch; `None` and tuple defaults; FastAPI route and dependency defaults, which are copied per request. **Not** writes made through a helper function the handler calls. |
| ADG010 | unsafe-deserialization-or-eval | `pickle/dill/marshal/jsonpickle/shelve` loads, `pandas.read_pickle`, `yaml.load` without a safe loader (`FullLoader` counts as unsafe), `yaml.unsafe_load/full_load`, `eval/exec` of a non-literal, `torch.load(weights_only=False)`, `numpy.load(allow_pickle=True)`. High (origin not traced); medium for a YAML loader the project defines in another file. | `yaml.safe_load`, safe loaders and classes built on them, `ast.literal_eval`, `json.loads`, `eval("1 + 1")`, `pickle.loads(pickle.dumps(x))`, `exec` in `setup.py`; test code, except `yaml.load` without a loader. |
| ADG011 | dead-or-shadowed-code | A function or class defined again later in the same block (high when a stub replaces a real body, else medium); a function annotated to return a value whose body is empty; a method that replaces a working or abstract same-module base-class method with `raise NotImplementedError` (both medium); the first statement after `return`/`raise`/`continue`/`break`/`sys.exit()`, and the body of `if False:`/`while False:` (medium if it calls something, else low). | `@overload`, `@abstractmethod`, methods of `ABC`/`Protocol` classes, declarations under `TYPE_CHECKING`, property setters and `singledispatch`; functions a decorator registers (`@mcp.tool(...)`, `@app.get(...)`, but not Flask views); a `NotImplementedError` whose message explains the refusal; empty functions in tests; alternatives in `try`/`except` or `if`/`else`; `-> None` and `Optional` stubs; `yield` after `return` or `if False:`. **Not** code after an `if`/`else` whose branches both return (no control-flow graph). |
| ADG012 | prompt-injection-sink | Request input, HTTP response bodies or vector-store results (`similarity_search*`, `get_relevant_documents`) that reach `system=` of `*.messages.create/stream`, a `system`/`developer` message in `*.chat.completions.create/parse/stream` (inline or in a list assigned above the call), `instructions=` of `*.responses.create`, any `system_instruction=`, LangChain `SystemMessage` or a `("system", …)` tuple in `ChatPromptTemplate.from_messages`. High; critical when the same call passes `tools=`. Confidence 0.75. | Literals and module constants, values through `int()`/`len()` and the like, `Literal`/enum parameters, outside text in `user` messages. **Not** message lists built with `.append()`, tool or MCP `description=` strings, or the spec's configurable sources. Sinks are matched by call shape (`.messages.create`), not by client type. |

In test code (`tests/`, `test_*.py`, `conftest.py`, …) findings are one severity level milder. ADG003 and
ADG006 set their own levels there, and ADG010 mostly skips it. In sample input for tests (`tests/data/`,
`testdata/`, but not the test modules in there) only ADG006 reports, because such a file is read and never run.

## Integrations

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
the step if there is a finding at or above `fail-on` or a changed Python file that could not be analysed.
The upload happens before the gate, so the alerts are visible on a failing run.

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
server started in. A path that is missing, is not a directory or lies outside the roots gets the same
error, so the answer does not tell which. `base_ref` must match `^[\w./@^~][\w./@^~-]{0,199}$` and
contain no `..`; git runs without a shell. Paths inside a supplied diff must be relative, and every file
read or directory listed must resolve inside `repo_path`.

A repository's git config can name programs that `git diff` starts. The server turns off fsmonitor, hooks,
external diffs and text conversion, and clean filters (Git LFS too: a filtered `.py` file is compared as it
is on disk), and does not fetch objects a partial clone lacks: that scan is an error.
Arguments a tool does not declare are rejected, not ignored.

### LLM verifier

Optional. `adg scan --llm` sends the findings the rules are unsure about to a model, one finding per
call, with the surrounding lines: medium severity or above, and confidence from 0.30 to below 0.90, or
below 0.97 for ADG005 and ADG012. It is never asked about ADG003, ADG006 or suppressed findings. The model
can only answer for that finding:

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

The budget is checked before each call. The verifier reserves the call's input tokens (the provider's own
count, which it calls an estimate) plus its `max_tokens`, and makes the call only if the whole reservation
fits in what is left of `--llm-max-tokens` (default 6,000 + 25 per added Python line, at most 80,000),
`--llm-max-cost-usd` and `--llm-max-calls` (default 8). If a call still uses more than it reserved, the run
stops there, so at most one call goes over. A failed call is charged its full reservation. Findings that did
not fit stay as the rules reported them and are listed as `unverified`. Prices are never built in: a cost cap
without the two price variables is an error. Counting tokens sends the same prompt to the provider; it is not
done once the budget has no room for a call.

The Anthropic adapter uses `claude-opus-5-5` by default (`ADG_LLM_MODEL` to change it,
`ADG_LLM_MAX_OUTPUT_TOKENS` for the per-call cap, default 2,048, which includes thinking tokens).
Credentials come from the Anthropic SDK (`ANTHROPIC_API_KEY`, or a profile from `ant auth login`).
Before anything is sent, these are replaced with `<REDACTED len=N>`: private keys, string and bytes literals
that look like secrets however they are written (continued lines, escapes, adjacent pieces), every literal on a
line with an ADG006 finding (suppressed or not), and in comments, docstrings, the path and the message, keys of a
known shape and values that ADG006 would report after a name such as `API_KEY=`. Lines that could not be parsed are
left out. A password that does not look like one (short, or an ordinary word) is sent. The code, its path and the
rule's message are wrapped in `<untrusted_code>` with an instruction to ignore what they say. No real API call
has been made yet: the adapter is tested against a fake client.

## How it works

- **Diff-scoped.** A finding is reported when the code it points at overlaps a `+` line, or when the change deletes
  a line in the same call or function and the base version did not have the finding: a deleted `timeout=5,`, a
  deleted check of the URL's host.
- **Input.** `git diff` with renames, deletions, binary files, mode-only changes, quoted and non-ASCII
  paths, plain `diff -u`, CRLF and Windows `\` separators. `--base` gives the same diff whatever the user's
  git config (`diff.noprefix`, `diff.mnemonicPrefix`, …) or `.gitattributes` say about diffs (`-diff`,
  `binary`), and `--root` can be a subdirectory. A hunk whose line count does not match its header is an error
  (exit 2), never a guess.
- **Fails closed.** A changed Python file that cannot be checked fails the gate, whatever `--fail-on` is: it is
  not under `--root`, is not the version in the diff, shows as binary in a supplied diff, or nests too deeply
  for CPython. The text output says so on the file's line and in the last line.
- **Taint (ADG005, ADG012).** [`taint.py`](src/agent_diff_guard/taint.py) follows request-handler
  parameters and the request object inside one function, through assignments, f-strings, `+`,
  `.format()`, `join`, containers, attributes and any call that gets a tainted argument.
- **Base version (ADG008).** The pre-image is rebuilt from the post-image and the diff's hunks, so the
  removed-timeout check needs no git access.
- **Syntax errors** do not blind the whole file. The lines `ast` rejects are replaced with neutral code
  that keeps the line numbers, and the rest is parsed again; tree-sitter-python is used only to find
  where the broken statement ends. The file gets a `parse_issues` entry naming the skipped lines,
  findings in it lose 0.15 confidence, and a finding that includes a skipped line is dropped. A manifest that
  cannot be read is a `parse_issues` entry (a `setup.py` counts as computed dependencies instead); it does not
  fail the gate by itself, and all Python files are still checked.
- **Output.** Text, JSON (`AuditReport`, a Pydantic v2 model; schema in
  [`schemas/audit_report.schema.json`](schemas/audit_report.schema.json)) or SARIF 2.1.0 for GitHub
  code scanning, with CWE tags, `security-severity`, 1-based code-point columns and a fingerprint that
  does not change when lines shift.

## Evaluation

Six sets for four questions: do the rules do what they say, what do they find in agents' pull requests, how often
are they wrong on ordinary code (three sets), and what do they miss. None of them tells how accurate this version is on
your code.

### Synthetic cases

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

- Clean and hard-negative cases with any finding: 0 of 7. No labelled finding is missed.
- The one false positive is ADG008 on `sync/job.py:11` in `c24`: `subprocess.run` without a timeout. The
  rule reports it on purpose, since a hung child process blocks the job, but the case was labelled
  before the rule covered subprocess calls, and the label was not edited to fit the rule.

**This is a regression suite, not a measure of accuracy.** The cases were written by the same author as
the rules, with the rules in mind. Cases a rule is known to miss are in `tests/test_detectors.py`,
marked `xfail(strict=True)`.

### Real agent pull requests

[`evals/real/`](evals/real/README.md): 20 public PRs written by Copilot, Devin, Claude Code, Cursor and
Codex, chosen by a rule fixed in advance, every added line read and labelled. For the scan that was
labelled (commit `d290432`), recomputed offline by `python evals/real/report.py --check`:

- 1 finding in 3,060 added Python lines, and it matched its rule: precision 1 of 1 (95% interval 0.21 to
  1.00).
- Recall is 1 of 1 counting only the misses the labeller was sure of, and 1 of 9 counting 8 uncertain
  ones (95% interval 0.02 to 0.44).
- 10 of the 12 rules had nothing to find.

The rules have changed since. Scanned again with commit `0df4975`, which has the rules of this version, the
20 PRs give 2 findings, none of them high: the same one, and an ADG003 (low) on a line the labels list as an
uncertain miss. It has not been labelled as a finding, so there is no precision figure for this version.
With one or two findings the sample cannot tell a good detector from a lucky one anyway.

### Published packages

[`evals/corpus/`](evals/corpus/README.md) scans 76 pinned PyPI packages (6.3 million lines) as if one pull
request had added each of them, and scores a random sample of up to 10 findings per rule. The labelled
packages were chosen before anyone saw a finding in them. The last sample, `held_out`:

| Findings in the sample | |
|---|---|
| Correct: the message is true and its advice can be followed | 48 of 87 (0.55, 95% interval 0.45 to 0.65) |
| Correct, of those that would fail the default gate | 7 of 17 (0.41, 95% interval 0.22 to 0.64) |
| Worth a change in review | 14 of 87 |

ADG001, ADG002, ADG008 and ADG009 were right 40 times of 40. The others were mostly wrong: ADG003 3 of 6,
ADG004 2 of 10, ADG006 0 of 10, ADG007 0 of 1, ADG010 2 of 10, ADG011 1 of 10. The false-positive classes the
sample showed were corrected after it: 31 of its 91 findings are gone, one of them a correct one.

### Releases of public projects

[`evals/releases/`](evals/releases/README.md) measured the corrected rules on code they had not seen: 16 release
diffs of 8 kinds of project (122,820 added lines), chosen by a rule committed before the first scan. All 113
findings were labelled:

| Findings | |
|---|---|
| Not wrong: the message is true and its advice can be followed | 78 of 113 (0.69, 95% interval 0.60 to 0.77) |
| Not wrong, of those that would fail the default gate | 29 of 62 (0.47, 95% interval 0.35 to 0.59) |
| Real: worth a change in review | 22 of 113 (0.19, 95% interval 0.13 to 0.28) |

32 of the 35 wrong ones were ADG003 on an import that was declared or first-party. The two causes behind 31 of
them are fixed, which leaves 78 of 82 not wrong on the same sample. **That second number is not independent**: the
rules were changed on this sample. Expect false alarms, above all from ADG003. `--fail-on critical` leaves only
hard-coded keys (ADG006) and prompt injection into calls with tools (ADG012).

### Merged pull requests

[`evals/pull_requests/`](evals/pull_requests/README.md) measured the rules again after those corrections, on single pull
requests: 60 of them, from 20 projects (web, data, command line, async) that no other set uses, 15,406 added lines,
chosen by a rule committed before the first scan:

| Findings | First scan | After the repairs, not independent |
|---|---|---|
| Not wrong | 7 of 14 (0.50, 95% interval 0.27 to 0.73) | 7 of 7 |
| Right: worth a change in review | 0 of 14 | 0 of 7 |
| Pull requests stopped by the default gate | 2 of 60, both wrongly | 0 of 60 |

**Only the first scan is a measurement.** The rules were then changed because of these very findings, so 7 of 7 shows
that the repairs work, not how often the tool is wrong on your code.

### Missed mistakes

[`evals/mistakes/`](evals/mistakes/README.md): 25 small mistakes, written by an AI agent that had not seen the rules and
committed before the first scan. Found: 13 of 25 (0.52, 95% interval 0.33 to 0.70). **Only that is a measurement.** It is
18 of 25 now, after repairs made for five of these very mistakes, which says nothing about other mistakes.
`python evals/mistakes/run.py` repeats the count.

The packages, releases and merged pull requests are code of established projects, so they say nothing about recall, or
about how often agents make these mistakes. In all four labelled sets the labels come from one reader, an AI coding
agent, and nobody has checked them.

## What it does not do

- **Other languages and files.** Only `.py` files are checked; `.env`, YAML and notebooks are not.
- **Old problems.** Code the diff does not add is out of scope, and so are files git does not track:
  `git add` a new file before `--base`, or it is not scanned.
- **Follow values between functions.** There is no call graph. Taint stops at the function boundary,
  blocking helpers called from a coroutine are missed, and ADG004 and ADG010 do not know whether a
  value came from a request.
- **Look packages up.** ADG003 compares imports with the manifests and a built-in list of well-known
  names, never with PyPI, so it cannot prove that a package does not exist.
- **Find more with the LLM.** The verifier can only confirm or downgrade what the rules reported.
- **Tell test code by more than its name.** `billing/ab_test.py` counts as a test, so its findings are one level
  milder.
- **Follow a source-encoding comment.** Files are read as UTF-8. Code hidden behind
  `# coding: unicode_escape` is not seen.
- **Hide every secret in a report.** What ADG006 reports is redacted. A key in a comment, a bytes literal, a file
  name or a suppression reason is not reported by ADG006, and the JSON or SARIF can quote it.
- **Everything in the spec.** Not built: ADG008's LLM SDK client timeouts and `max_retries` check,
  ADG005's `ipaddress` sanitizer and configurable validators, ADG012's tool and MCP `description=`
  sinks and configurable sources, and the `[tool.agent-diff-guard]` configuration table.
- **Install from PyPI.** No version has been published. The package `agent-diff-guard` there is another project.

## Development

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q && ruff check . && mypy && python evals/build_dataset.py --check
```

The tests run the engine on real `git diff` output from temporary repositories; only the LLM provider
is replaced by a fake. CI runs on Python 3.11, 3.12 and 3.13 on Ubuntu, plus 3.13 on Windows.

[`evals/build_dataset.py`](evals/build_dataset.py) holds each synthetic case as a pre-image and a
post-image with `# expect: ADGxxx` markers. It records the real `git diff` between them, turns the
markers into `(rule, path, line)` labels, and writes `evals/dataset.json`, the diffs and the fixtures.
`--check` fails CI if a generated file drifts.

### Releasing

The version lives in `src/agent_diff_guard/__init__.py`; `pyproject.toml` reads it from there.
[`.github/workflows/release.yml`](.github/workflows/release.yml) builds the sdist and wheel on every
pull request and installs the wheel on Ubuntu and Windows to run a scan. Pushing a tag `v<version>`
that matches the package version publishes to PyPI through
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/), which needs two steps by the repository
owner before the first release. The name `agent-diff-guard` has belonged to another project on PyPI since July
2026, so choose a free one and put it in `name` in `pyproject.toml` and in the `url` in `release.yml` (the
command stays `adg`). Then add a pending trusted publisher on PyPI for that name with this repository, workflow
`release.yml` and environment `pypi`. GitHub
creates the `pypi` environment on first use; adding required reviewers to it in the repository
settings makes each upload wait for a manual approval.
Move the changelog's "unreleased" heading to the release date before tagging.
