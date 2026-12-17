# agent-diff-guard — Architecture Specification

Status: **v1 draft for review**. This document is the contract the code, the tests
and the evaluation harness are built against. When the code and this spec disagree,
the spec wins until the spec is changed in the same commit.

## 1. Problem

Coding agents (Claude Code, Codex, Cursor) produce diffs faster than humans review
them. They also have a recognisable failure profile: they swallow exceptions to make
a test pass, import packages that do not exist, call blocking clients from `async`
code, interpolate user input into SQL or prompts, and leave stubs behind.

`agent-diff-guard` (`adg`) reviews **only what a diff changes**, with a fast
deterministic AST engine first and an optional, budget-capped LLM verifier second.
It runs in three places:

1. locally before a commit (`adg scan --staged`),
2. in CI on a pull request (`adg scan --base main`, SARIF + inline review comments),
3. inside the agent loop itself, through an MCP server the agent calls before it commits.

### Non-goals (v1)

- Whole-repository auditing. Pre-existing issues in unchanged lines are out of scope.
- Languages other than Python. Non-Python files in a diff are parsed for paths but
  not analysed.
- Inter-procedural or cross-file taint tracking. Taint analysis is intra-function.
- Auto-fixing.

## 2. Pipeline

```
unified diff ──► diff_parser ──► FileDiff[] (path, status, added line set)
                                     │
                     FileSource ─────┤  post-image text of each changed .py file
                                     ▼
                              ast.parse (per file)
                                     │  SyntaxError → ParseIssue, file skipped
                                     ▼
                     rules (12, pure functions of RuleContext)
                                     │
                                     ▼
                  diff-scope filter → dedupe → sort  ═══►  deterministic Findings
                                     │
                     (optional) LLM verifier on flagged hunks ±15 lines
                                     ▼
                         ScanResult ──► reporters (terminal | json | sarif)
```

The deterministic engine has **no third-party runtime dependencies**. Everything
network- or framework-related lives behind optional extras.

## 3. Package layout

```
src/agent_diff_guard/
  __init__.py          # __version__
  models.py            # Severity, Finding, ParseIssue, FileDiff, Hunk, ScanResult
  diff_parser.py       # unified diff → FileDiff[]
  sources.py           # FileSource protocol + Git (worktree/index/rev) and in-memory impls
  project.py           # manifest loading, declared distributions, first-party packages
  engine.py            # orchestration: parse → rules → scope filter → dedupe → sort
  rules/
    __init__.py        # registry: ALL_RULES, get_rule(), select_rules()
    base.py            # Rule protocol, RuleHit, RuleContext, helpers (aliases, taint)
    adg001_silent_except.py … adg012_prompt_injection_sink.py
  verifier/            # Milestone 2
    base.py            # Verifier protocol, VerifierVerdict (pydantic), BudgetController
    context.py         # hunk windowing (±15 lines), token estimation
    providers/{openai.py, anthropic.py, gemini.py, mock.py}
    pricing.py         # USD per 1M tokens, per model
  reporters/           # Milestone 3
    terminal.py, json_reporter.py, sarif.py
  cli.py               # Milestone 3 (`adg`)
  mcp_server.py        # Milestone 3
evals/
  build_dataset.py     # source of truth for the dataset; regenerates dataset.json
  dataset.json         # 25 synthetic PR diffs with labelled expected findings
  run_benchmark.py     # Milestone 4
tests/
```

Each milestone adds its own directories and modules; nothing is created ahead of time
as an empty placeholder (ADG011 would rightly flag such stubs in this very repository).

## 4. Data model (`models.py`)

All core models are frozen, slotted `dataclasses` (no pydantic in the engine).

| Type | Fields |
|---|---|
| `Severity` | `StrEnum`: `low`, `medium`, `high`, `critical`; ordered. |
| `Hunk` | `old_start, old_len, new_start, new_len: int`, `added: tuple[int, ...]` (new-file line numbers of `+` lines) |
| `FileDiff` | `path: str` (new path, POSIX, no `a/` `b/` prefix), `old_path: str \| None`, `status: added\|modified\|deleted\|renamed`, `hunks: tuple[Hunk, ...]`, `is_binary: bool`; property `added_lines: frozenset[int]` |
| `Finding` | `rule_id: str` (`ADG001`…), `rule_name: str`, `severity: Severity`, `path: str`, `line: int`, `end_line: int`, `col: int`, `message: str`, `snippet: str`, `confidence: float` (deterministic = 1.0 unless a rule says otherwise), `verified: bool \| None` (None = not verified) |
| `ParseIssue` | `path: str`, `line: int \| None`, `message: str` |
| `ScanResult` | `findings: tuple[Finding, ...]`, `parse_issues: tuple[ParseIssue, ...]`, `notes: tuple[str, ...]` (e.g. "ADG003 disabled: no manifest"), `files_scanned: int`, `duration_ms: float`, `cost_usd: float`, `tokens_in: int`, `tokens_out: int` |

`Finding` identity for deduplication is `(rule_id, path, line)`.

## 5. Diff parsing (`diff_parser.py`)

Input: text of a unified diff as produced by `git diff` (with or without
`diff --git` headers, with or without `index` lines).

Requirements:

- Handles `new file mode`, `deleted file mode`, `rename from/to`, `similarity index`,
  `Binary files … differ`, `\ No newline at end of file`, mode-only changes,
  `--- /dev/null` / `+++ /dev/null`, quoted paths with spaces, and CRLF input.
- Strips `a/` and `b/` prefixes only when present (`--no-prefix` diffs work too).
- Hunk header `@@ -a,b +c,d @@` where `,b`/`,d` default to 1. Line numbers in
  `Hunk.added` are **post-image** line numbers.
- A malformed hunk raises `DiffParseError` with the diff line number; the parser never
  silently produces wrong line numbers.
- Pure function: `parse_unified_diff(text: str) -> list[FileDiff]`.

## 6. File sources (`sources.py`)

The diff only contains hunks; rules need the whole post-image file to build an AST.

```python
class FileSource(Protocol):
    def read(self, path: str) -> str | None: ...  # post-image text, None if absent
    def list_files(self) -> tuple[str, ...]: ...  # repo-relative POSIX paths
```

Implementations: `WorktreeSource(root)`, `GitIndexSource(root)` (`git show :path`,
used by `--staged`), `GitRevSource(root, rev)`, `InMemorySource(mapping)` (tests and
evals). `ProjectContext` (manifests, first-party packages) is loaded from the same
source so that a dependency added in the same diff counts as declared.

## 7. Diff scoping

A finding is **in scope** iff the line span `[node.lineno, node.end_lineno]` of the
rule's *scope node* intersects the file's added lines. The reported `line` is always
the rule's *anchor line* (table in §8). Files with status `deleted` are never scanned.
Only paths ending in `.py` are analysed (`.pyi` stubs are skipped).

This is the core promise: `adg` never reports an issue the diff did not touch.

## 8. Deterministic rules

Every rule is a class implementing:

```python
@dataclass(frozen=True, slots=True)
class RuleHit:
    node: ast.AST  # anchor: gives the reported line/column
    message: str
    scope: ast.AST | None = None  # node whose span decides diff scope (default: anchor)


class Rule(Protocol):
    id: ClassVar[str]
    name: ClassVar[str]
    severity: ClassVar[Severity]
    description: ClassVar[str]

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]: ...
```

Rules report `RuleHit`s; the engine turns them into `Finding`s (path, line, column,
snippet, severity), so rules never repeat that bookkeeping.

`RuleContext` gives the parsed module, path, source lines, an import alias resolver
(`call_name(call) -> "requests.get"` across `import x as y` and
`from x import y as z`), bindings of names to constructors (`s = requests.Session()`),
module constants, the `ProjectContext`, and a simple intra-function taint helper.

Rules see the whole module; the engine applies the scope filter. Rules must not raise:
an internal rule error becomes a `ParseIssue` for that file and the scan continues.

### Severity & exit code

`critical` and `high` findings make `adg scan` exit `1` by default (`--fail-on`
overrides the threshold). Exit `2` = usage or diff parse error.

### Shared definitions

- **Request taint source**: an expression reading from a name `request` via
  `.args`, `.form`, `.json`, `.values`, `.data`, `.files`, `.headers`, `.cookies`,
  `.GET`, `.POST`, `.query_params`, `.path_params`, `.get_json()`; and the
  parameters of a function decorated with a route decorator (`@*.route`, `@*.get`,
  `@*.post`, `@*.put`, `@*.patch`, `@*.delete`, `@*.websocket`) other than
  `self`/`request`/`db`/`session` and parameters whose default is a `Depends(...)` call.
- **Taint propagation**: within one function, through assignment, augmented
  assignment, f-strings, `%`/`.format`, `+`, subscripts and attribute access on
  tainted values, `await` of a tainted expression, and calls to `str()`/`.strip()`/`.lower()`. No propagation through
  other calls or across functions.
- **Module constant**: a module-level name assigned exactly once, to a string literal,
  and spelled `UPPER_CASE`.

| ID | Name | Severity | Fires when | Anchor line / scope node | Explicitly NOT flagged |
|---|---|---|---|---|---|
| ADG001 | `silent-except` | medium | An `except` handler whose body consists only of `pass`, `...`, `continue` or a bare docstring/string expression, and whose type is bare, `Exception` or `BaseException` (or a tuple containing one). | `except` line / handler | Narrow exception types (`except KeyError: pass` is an intentional idiom); handlers that log, re-raise, return, assign or call anything; `contextlib.suppress`. |
| ADG002 | `blocking-io-in-async` | medium | Inside an `async def` body (not inside a nested sync `def`/`lambda`): `time.sleep`, `requests.*` (and HTTP methods on a name bound to `requests.Session()`/`httpx.Client()`), `urllib.request.urlopen`, `httpx.<get\|post\|put\|patch\|delete\|request\|stream>` (sync module functions), `httpx.Client(...)`, `subprocess.<run\|call\|check_call\|check_output>`, `os.system`, and `open(...)` / `Path.read_text/read_bytes/write_text/write_bytes`. | call line / call | `await`ed calls; calls wrapped in `asyncio.to_thread`/`run_in_executor` (passed as a function, not called); `httpx.AsyncClient`; nested sync functions. |
| ADG003 | `hallucinated-import` | high | A top-level imported module that is not stdlib (`sys.stdlib_module_names`), not first-party (package/module found in repo root or `src/`), and not provided by any declared distribution. | import line / import stmt | Relative imports; imports inside `try:` whose handlers catch `ImportError`/`ModuleNotFoundError`; imports under `if TYPE_CHECKING:`; `__future__`. |
| ADG004 | `sql-injection` | critical | First argument of `*.execute`, `*.executemany`, `*.executescript`, `*.raw`, `*.extra(where=…)`, `sqlalchemy.text`, `pandas.read_sql*` is an f-string, `%`-format, `.format()` call or `+` concatenation that interpolates any non-constant value — directly, or through a local name whose most recent assignment in the same function is such an expression. | call line / call | Parameterised queries; interpolations of module constants or literals only; `sqlalchemy.text(":param")` with `bindparams`. |
| ADG005 | `ssrf` | high | URL argument (first positional or `url=`) of `requests.*`, `httpx.*`, `urllib.request.urlopen`, `urllib.request.Request`, or `.get/.post/.put/.patch/.delete/.request/.stream` on a name bound to `httpx.Client`/`httpx.AsyncClient`/`requests.Session`/`aiohttp.ClientSession` is request-tainted **and the taint reaches the scheme or host part** of the URL. | call line / call | Tainted values that appear only after a constant `scheme://host/` prefix (path/query injection, not SSRF); URLs from config or constants. |
| ADG006 | `hardcoded-secret` | critical | A string literal of length ≥ 16 with Shannon entropy ≥ 3.5 bits/char assigned (assignment, annotated assignment, keyword argument, dict key/value pair) to a name/key matching `(?i)(secret\|token\|api[_-]?key\|passw(or)?d\|private[_-]?key\|access[_-]?key\|client[_-]?secret)`, or any literal matching a known-prefix pattern (`AKIA[0-9A-Z]{16}`, `ghp_[A-Za-z0-9]{36}`, `xox[bap]-…`, `-----BEGIN … PRIVATE KEY-----`). | literal line / literal | Placeholders (contains `example`, `changeme`, `dummy`, `placeholder`, `your`, `xxx`, `<`, `{`, `$`); values that look like URLs or paths; env lookups; names ending in `_url`, `_path`, `_file`, `_name`, `_header`, `_field`. Files under `tests/` use the same rule (leaked test keys are still leaked). |
| ADG007 | `orm-n-plus-one` | medium | Inside the body of a `for`/`async for` loop or a comprehension, a query call: `<Model>.objects.<get\|filter\|exclude\|first\|last\|count\|exists\|all>`, `session.query(...)`, `session.execute(...)`, `session.scalar(s)(...)`, `session.get(...)` (receiver named `session`/`db` or ending in `_session`/`_db`, not bound to an HTTP client), `await <x>.fetch*(...)` on a DB connection name (`conn`, `connection`, `pool`, `db`), where the query depends on the loop variable. | query call line / call | Loops over literal tuples/lists/sets; queries that do not reference the loop target; bulk queries before the loop (`filter(id__in=…)`, `select_related`, `prefetch_related`, `selectinload`). |
| ADG008 | `missing-http-timeout` | medium | `requests.<get\|post\|put\|patch\|delete\|head\|options\|request>` or `.<same>` on a name bound to `requests.Session()` without a `timeout=` keyword; `httpx.Client(…)`/`httpx.AsyncClient(…)`/`httpx.<method>(…)` with `timeout=None`; `urllib.request.urlopen` without `timeout`. | call line / call | Calls with `**kwargs` (timeout may be inside); `httpx` calls without `timeout` (httpx defaults to 5 s). |
| ADG009 | `mutable-default` | low | A parameter default that is a `list`/`dict`/`set` display, a list/dict/set comprehension, or a call to `list()`, `dict()`, `set()`, `collections.defaultdict/OrderedDict/deque()`. | default line / default expr | `None`, tuples, `frozenset()`, `dataclasses.field(default_factory=…)`, `pydantic.Field(default_factory=…)`. |
| ADG010 | `unsafe-deserialization` | critical | `eval`/`exec` with a non-literal argument; `pickle.load(s)`, `cPickle`, `dill.load(s)`, `marshal.load(s)`, `shelve.open`, `jsonpickle.decode`; `yaml.load`/`yaml.load_all` without `Loader=SafeLoader\|CSafeLoader` (or with `Loader=yaml.Loader/UnsafeLoader/FullLoader`); `yaml.unsafe_load`; `torch.load` without `weights_only=True`. | call line / call | `eval`/`exec` on string literals; `ast.literal_eval`; `yaml.safe_load`; `json.loads`. |
| ADG011 | `dead-stub` | medium | A function or method whose body (after an optional docstring) is only `pass`, `...`, or `raise NotImplementedError[(…)]`. | `def` line / def | `@abstractmethod`, `@overload`, any method of a class whose direct bases include `Protocol`/`ABC` or whose metaclass is `ABCMeta` (a concrete subclass's stub *is* flagged), functions inside `if TYPE_CHECKING:`. |
| ADG012 | `prompt-injection-sink` | high | A request-tainted value reaches the **system** instruction of an LLM call: the `content` of a message dict with `"role": "system"` (or `"developer"`) in `messages=` of `*.chat.completions.create`/`*.responses.create`, the `system=` kwarg of `*.messages.create`, `system_instruction=` of `GenerativeModel(...)`/`generate_content(...)`, or `instructions=` of `*.responses.create`. | LLM call line / call | Tainted values in `"role": "user"` messages (that is the intended channel for untrusted input). |

Each rule ships with unit tests for at least two positive catches and at least two
false-positive edge cases from the "NOT flagged" column.

## 9. Hallucinated imports: dependency resolution (`project.py`)

Declared distributions are read from, in order, all that exist:

1. `pyproject.toml`: `[project].dependencies`, `[project.optional-dependencies]`,
   `[dependency-groups]`, `[tool.poetry.dependencies]`, `[tool.poetry.group.*.dependencies]`;
2. `requirements*.txt` and `requirements/*.txt` (follows `-r` includes; `-c` constraint files install nothing and are not read; ignores
   options, URLs and comments; reads `name @ url` and `-e …#egg=name`).

Distribution names are normalised per PEP 503 (`[-_.]+` → `-`, lowercase).
An import `foo.bar` is **provided** if any of:

- normalised `foo` equals a declared distribution name (with `-` ↔ `_`);
- a static alias table maps it: `yaml→pyyaml`, `jwt→pyjwt`, `dateutil→python-dateutil`,
  `bs4→beautifulsoup4`, `PIL→pillow`, `sklearn→scikit-learn`, `cv2→opencv-python*`,
  `dotenv→python-dotenv`, `attr→attrs`, `google.*→google-*`/`protobuf`,
  `psycopg2→psycopg2*`, `magic→python-magic`, `multipart→python-multipart`,
  `jose→python-jose`, `slugify→python-slugify`, `Crypto→pycryptodome`, `bson→pymongo`,
  `MySQLdb→mysqlclient`, `docx→python-docx`, `telegram→python-telegram-bot`;
- `importlib.metadata.packages_distributions()` in the running interpreter maps the
  import name to a declared distribution (mapping only — the distribution must still
  be declared).

If no manifest exists at all, ADG003 is disabled for that scan (and says so in the
result) rather than flagging every third-party import.

## 10. Engine (`engine.py`)

```python
def scan(diff_text: str, source: FileSource, *, rules: Sequence[Rule] = ALL_RULES,
         verifier: Verifier | None = None) -> ScanResult  # `verifier` lands in Milestone 2
```

1. Parse the diff. 2. For each non-deleted `.py` file, read the post-image; `None`
→ `ParseIssue("file not found")`. 3. `ast.parse(text, filename=path)`;
`SyntaxError` → `ParseIssue` with line, file skipped, scan continues. 4. Run every rule.
5. Keep in-scope findings. 6. Deduplicate on `(rule_id, path, line)`, keeping the
highest severity. 7. Sort by `(severity desc, path, line, rule_id)`.
8. Optional verifier pass (§11). The engine is synchronous; the verifier is async and
driven by `asyncio.run` at the CLI boundary.

## 11. LLM verifier (Milestone 2, summary)

- Purpose: cut false positives and explain findings. It **never adds** findings the
  AST engine did not raise (keeps cost bounded and output auditable).
- Input per finding group: the flagged hunk(s) plus ±15 lines of post-image context,
  merged when windows overlap, one request per file. Never the whole file, never
  unflagged files.
- Output: pydantic v2 model `VerifierVerdict {finding_key, verdict: confirmed|dismissed|uncertain, confidence: float[0,1], rationale: str ≤ 400 chars}`,
  validated strictly; invalid JSON → one retry, then `uncertain`.
- Providers: OpenAI, Anthropic, Gemini via raw `httpx.AsyncClient` (no vendor SDKs),
  plus `MockLLMVerifier` (deterministic, offline: confirms every finding with
  confidence 0.9 and returns token counts from the same estimator). The mock exists to
  test plumbing and budgeting; **it does not measure verifier quality**.
- Budget: `--max-usd` per diff (default 0.05) and `--max-tokens`; requests are ordered
  by severity and stop when the next request would exceed the budget; skipped
  findings keep `verified=None`. Cost = estimated tokens × `pricing.py` table, reported
  as an estimate.

## 12. Reporters, CLI, Action, MCP (Milestone 3, summary)

- `adg scan --diff FILE|-`, `--staged`, `--base REF`, `--format terminal|json|sarif`,
  `--fail-on SEVERITY`, `--verify PROVIDER`, `--max-usd`.
- CLI framework: **Click** (single small dependency; Typer adds Rich and more).
- SARIF v2.1.0: one `run`, `tool.driver.rules` from the registry, `results` with
  `physicalLocation.region.startLine`, `partialFingerprints` from `(rule_id, path, snippet hash)`.
- `action.yml`: composite action; runs `adg scan --base ${{ github.base_ref }} --format json`
  and posts inline review comments on the PR via the REST API, plus uploads SARIF.
- MCP: `adg[mcp]` extra on the official `mcp` SDK (protocol correctness over saving
  a dependency). Tools: `audit_staged_diff(repo_path)` and
  `audit_file(path, content?)` returning JSON findings.

## 13. Evaluation (`evals/`)

### Dataset format

`evals/dataset.json` is generated by `evals/build_dataset.py`: each case is written as
pre-image and post-image file contents, committed into a throw-away git repository,
and the diff is produced by real `git diff`. Expected findings are marked in the
post-image source with an `# expect: ADGxxx` trailing comment, which the builder
strips and converts into `(rule_id, path, line)`. This removes hand-counted line numbers
as a source of label errors.

```json
{
  "version": 1,
  "cases": [{
    "id": "c01-sqli-fstring",
    "title": "...",
    "kind": "positive | hard_negative | mixed | clean | robustness",
    "rules": ["ADG004"],
    "diff": "diff --git a/... ",
    "files": {"app/db.py": "<post-image>"},
    "expected": [{"rule_id": "ADG004", "path": "app/db.py", "line": 14}],
    "expected_parse_issues": [],
    "notes": "..."
  }]
}
```

`files` holds the post-image of every non-deleted file in the case, manifests included,
so a scan only needs `InMemorySource(files)`.

v1 contents: 25 cases, 46 labelled findings (every rule has 2–6), and 7 cases with no
expected findings (4 hard negatives, 3 clean/deletion PRs) that drive the false positive
rate. Robustness cases cover a syntax error, a rename, a dependency added in the same
diff, a deletion-only PR, non-Python files, and pre-existing issues outside the diff.
`python evals/build_dataset.py --check` fails CI if `dataset.json` drifts from its source.

### Metrics (`run_benchmark.py`)

- Matching: a prediction is a true positive iff an unmatched expected finding has the
  same `rule_id`, `path` and `line` (exact; one-to-one).
- **Precision**, **Recall**: micro-averaged over all cases.
- **Macro-F1**: mean of per-rule F1 over the 12 rules; a rule with zero expected and
  zero predicted findings is excluded from the mean (and listed as such).
- **False Positive Rate**: share of cases with no expected findings in which `adg`
  reported at least one finding (case-level false alarm rate).
- **P95 scan time**: 95th percentile of per-case wall-clock `scan()` time over N=20
  repetitions, reported with the machine description.
- **Cost per PR**: mean estimated USD per case from the verifier budget controller.
  Offline runs use `MockLLMVerifier` and are labelled "estimated, offline"; numbers
  from real providers are only published when they were actually run.

### Known limitation (stated in the README too)

The 25 cases are synthetic and were written by the same author as the rules, so
benchmark numbers on them are an **upper bound**, closer to a regression suite than to
real-world accuracy. Mitigations: hard negatives make up a large share of the set;
each case says why it exists; and the harness accepts any external dataset with the
same schema (`run_benchmark.py --dataset path`) so a held-out set can be added.

## 14. Engineering standards

- Python ≥ 3.11; `src/` layout; `hatchling` build backend.
- `mypy --strict` clean, `ruff check` + `ruff format` clean (rule sets `E,F,W,I,B,UP,SIM,RUF,PT,ANN,S`
  with per-file test ignores).
- Runtime deps: `click` only (for the `adg` entry point); the engine itself imports
  nothing outside the stdlib. Extras: `verify` (`httpx`, `pydantic>=2`), `mcp` (`mcp`),
  `all`.
- One conventional commit per milestone.
