# Tutorial: review an async change with `adg scan --explain`

No network needed. You need git, Python 3.11+ and a clone of this repository with the tool
installed (`pip install -e .`).

## The change

[`examples/async_feeds/before/feeds/poller.py`](../examples/async_feeds/before/feeds/poller.py)
polls a list of feeds. The code is synthetic: `fetch` only awaits `asyncio.sleep(0)`. The task was
"one failing feed must not stop the rest, and wait a little between requests". The first draft,
[`first-draft.diff`](../examples/async_feeds/first-draft.diff), turns `poll` into this:

```python
async def poll(names: list[str], lines: list[str] = []) -> list[str]:
    for name in names:
        try:
            lines.append(await fetch(name))
        except Exception:
            pass
        time.sleep(0.1)  # be polite to the server
    return lines
```

It also edits one argument of a `subprocess.run` call further up. The code runs and returns a list,
so a quick manual test does not show that anything is wrong.

## Scan it

```bash
python examples/async_feeds/run.py
```

The script applies the diff to a temporary copy of `before/`, called `work` below, and scans it.
This is its real output for the first draft:

```console
$ adg scan --diff first-draft.diff --root work --explain
== Fails the gate (2) ==

feeds/poller.py:30  ADG009 high     Default `lines=[]` is created once and shared by every call of `poll`, which mutates or returns it: default to None and build a new value inside the function.
    changed: line 30
    + 30 | async def poll(names: list[str], lines: list[str] = []) -> list[str]:

feeds/poller.py:36  ADG002 high     `time.sleep` blocks the event loop inside `async def poll`: use an async client or `await asyncio.to_thread(...)`.
    changed: line 36
    + 36 |         time.sleep(0.1)  # be polite to the server

== Below the gate (2) ==

feeds/poller.py:14  ADG008 medium   `subprocess.run` has no `timeout=`, so a child process that hangs blocks the caller forever.
    changed: line 18
      14 |     done = subprocess.run(
         | ...
    + 18 |         check=True,

feeds/poller.py:34  ADG001 medium   `except Exception` swallows every error silently: log it, re-raise, or catch a narrower type.
    changed: lines 34-35
    + 34 |         except Exception:
    + 35 |             pass

== Rules (4) ==

ADG001 silent-exception-swallow: Broad exception swallowed without logging or re-raise
  Why:  The failure leaves no trace: the caller carries on as if the step had worked, and nobody can tell later what broke.
  Fix:  Catch the exception you expect (`except KeyError:`) and let the rest propagate. If any failure really is acceptable here, record it first with `logging.exception(...)`.
  Docs: https://github.com/foxfordkz-cyber/agent-diff-guard/blob/main/docs/rules/ADG001.md

ADG002 blocking-io-in-async: Blocking call inside async def runs on the event loop
  Why:  An event loop runs one thing at a time: until this call returns, every other task in the process waits.
  Fix:  Await an async equivalent (`asyncio.sleep`, `httpx.AsyncClient`, `asyncio.create_subprocess_exec`), or run the call in a thread with `await asyncio.to_thread(func, ...)`.
  Docs: https://github.com/foxfordkz-cyber/agent-diff-guard/blob/main/docs/rules/ADG002.md

ADG008 unbounded-external-call: Network/LLM call or retry policy without a timeout or stop condition
  Why:  If the other side stops answering, the call or the retry loop never ends and holds its thread, worker or connection.
  Fix:  Pass an explicit `timeout=`, and give every retry a limit: `stop=stop_after_attempt(5)`, `max_tries=5`, or an attempt counter or deadline checked in the loop.
  Docs: https://github.com/foxfordkz-cyber/agent-diff-guard/blob/main/docs/rules/ADG008.md

ADG009 mutable-default-or-shared-state: Mutable default argument or request data stored in module-level state
  Why:  The object is created once and then shared, so data from one call or request shows up in the next.
  Fix:  Default to `None` and build the value inside the function. Keep per-request data out of module-level variables.
  Docs: https://github.com/foxfordkz-cyber/agent-diff-guard/blob/main/docs/rules/ADG009.md

findings: 4, files scanned: 1, gate: FAIL (fail-on: high)
[exit code 1]
```

## Read the report

- **Findings that fail the gate come first**, then the ones below it. Inside each group they are
  sorted by path and line, so you can walk through a file from top to bottom.
- **`path:line` is where the reported code starts**, the same line as in the JSON and SARIF output.
  **`changed:` is the part your diff touched.** For ADG008 they differ: the call starts on line 14,
  which the diff leaves alone, and the edit that dropped `timeout=10` is on line 18.
- **`+` marks an added line.** Unchanged lines are left out, except the first line of the code.
- **Each rule is explained once**, however many findings it has. `Docs` links to a page with a bad
  example, a good example and what the rule misses.

The four findings are real bugs in this draft: `lines` keeps its content between calls, a feed that
fails disappears without a message, `time.sleep` stops every other task in the process, and
a `git rev-parse` that hangs now blocks `revision` forever.

## Fix it

[`after-review.diff`](../examples/async_feeds/after-review.diff) builds the list inside the
function, catches only `FeedError` and records it, awaits `asyncio.sleep` and keeps the timeout:

```python
async def poll(names: list[str]) -> list[str]:
    lines = []
    for name in names:
        try:
            lines.append(await fetch(name))
        except FeedError as exc:
            lines.append(str(exc))
        await asyncio.sleep(0.1)  # be polite to the server
    return lines
```

The second half of the script's output:

```console
$ adg scan --diff after-review.diff --root work --explain
findings: 0, files scanned: 1, gate: PASS (fail-on: high)
[exit code 0]
```

## Use it on your branch

```bash
adg scan --base origin/main --explain
```

You can run this from any directory of the repository. The paths are always relative to its top
level, and your `diff.*` git settings do not change the result.

| Exit code | Meaning |
|---|---|
| `0` | no finding at or above `--fail-on` (default `high`). There may still be findings below it, or files that could not be checked |
| `1` | at least one finding at or above `--fail-on` |
| `2` | the scan did not run: unreadable diff, unknown ref, wrong options |

`--explain` changes only the text report. The exit code is the same with and without it, and
`--format json` and `--format sarif` do not accept it. Use those two for scripts: the text layout
may change between versions.
