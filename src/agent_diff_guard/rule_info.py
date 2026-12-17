"""What each built rule reports and what it does not, as plain text for the MCP server's
`explain_rule`. Kept in step with the rule table in README.md (tests/test_mcp_server.py checks it)."""

from __future__ import annotations

from agent_diff_guard.models import RuleId

REPORTS: dict[RuleId, str] = {
    RuleId.SILENT_EXCEPTION: "`except:`, `except Exception`/`BaseException` (or a tuple holding one) whose body is only `pass`, `...`, `continue` or `break`; `contextlib.suppress(Exception)` with import aliases resolved. High for bare/`BaseException`, else medium.",
    RuleId.BLOCKING_IO_IN_ASYNC: "Inside an `async def` body: `requests.*`, sync `httpx.*` functions, `urllib.request.urlopen`, `subprocess.run/call/check_*`, `os.system/popen`, `socket.create_connection`, `time.sleep` (low for `sleep(0)`), `open()` and `Path(...).read_text/...` (medium). Aliases (`import requests as rq`, `from subprocess import run as sh`) are resolved.",
    RuleId.UNRESOLVABLE_IMPORT: "Absolute imports whose top-level module is not stdlib (`sys.stdlib_module_names`), not a package in the repo (root or `src/`), and not provided by a dependency in `pyproject.toml` (`[project]`, optional deps, PEP 735 groups, Poetry) or `requirements*.txt`, using PEP 503 names and a table of known mismatches (`yaml`→`PyYAML`, `jwt`→`PyJWT`, …). A dependency added in the same diff counts.",
    RuleId.SQL_INJECTION: "First argument of `.execute/.executemany/.executescript/.exec_driver_sql/.raw`, `sqlalchemy.text`, `pandas.read_sql*` that is an f-string, `%`-format, `.format()` or `+` splicing a non-constant value, directly or through the last `name = ...` above the call in the same function.",
    RuleId.HARDCODED_SECRET: "String literals of ≥ 16 characters and ≥ 3.5 bits/char entropy assigned to a name, keyword, dict key or `os.getenv`/`os.environ.get` default whose name matches `secret|token|api_key|password|private_key|access_key|client_secret`; AWS/GitHub/Slack token prefixes and private-key headers anywhere. The value is redacted from snippets and fingerprints.",
    RuleId.UNSAFE_DESERIALIZATION: "`pickle/dill/marshal/jsonpickle/shelve` loads, `pandas.read_pickle`, `yaml.load` without a safe loader (`FullLoader` counts as unsafe), `yaml.unsafe_load/full_load`, `eval/exec` of a non-literal, `torch.load(weights_only=False)`, `numpy.load(allow_pickle=True)`. Severity high (origin not traced).",
}

DOES_NOT_REPORT: dict[RuleId, str] = {
    RuleId.SILENT_EXCEPTION: "Narrow types (`except KeyError: pass`); handlers that log, re-raise, return, assign or call anything.",
    RuleId.BLOCKING_IO_IN_ASYNC: "Awaited calls; functions passed to `asyncio.to_thread`; nested sync `def`s. **Not** blocking helpers called from the coroutine (no call graph yet).",
    RuleId.UNRESOLVABLE_IMPORT: 'Relative imports; `__future__`; imports under `if TYPE_CHECKING:` or in a `try` that catches `ImportError`; repositories with no manifest at all. No PyPI lookup, so "undeclared" and "does not exist" are not told apart.',
    RuleId.SQL_INJECTION: "Parameterised queries; f-strings of literals or module `UPPER_CASE` string constants. **Not** `q += value` or values that flow through other calls. No request taint yet, so every hit is severity high, confidence 0.6.",
    RuleId.HARDCODED_SECRET: "Placeholders (`your-…`, `changeme`, `${…}`, `<…>`), URLs and paths, names ending `_url/_path/_file/_name/_header/_field`, hash/digest names. `.env` files are not scanned (only `.py`).",
    RuleId.UNSAFE_DESERIALIZATION: '`yaml.safe_load`, `yaml.load(..., Loader=SafeLoader/CSafeLoader/BaseLoader)`, `ast.literal_eval`, `json.loads`, `eval("1 + 1")`.',
}
