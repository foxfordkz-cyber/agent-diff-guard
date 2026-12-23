# Offline report

[`report.html`](report.html) shows what `adg scan --format json` reports on three small synthetic
diffs, with the code before and after each change. Download it and open it in a browser: it is one
file with no external resources, no analytics and no network requests.

| Case | Shows | Gate |
|---|---|---|
| [`blocking-async`](cases/blocking-async/change.diff) | [ADG002](../../docs/rules/ADG002.md): `open`, `subprocess.run` and `time.sleep` inside `async def` | fail |
| [`swallowed-exceptions`](cases/swallowed-exceptions/change.diff) | [ADG001](../../docs/rules/ADG001.md): `except Exception: continue` and `suppress(Exception)` | warn |
| [`clean-control`](cases/clean-control/change.diff) | A similar change done safely, no findings | pass |

On the page, `j` and `k` move between findings, `/` goes to the text filter, `Esc` clears the
filters and `?` lists the shortcuts. Without JavaScript the whole report is still readable; only the
filters and shortcuts are missing.

## Rebuild and check

From the repository root, with the development install from the [main README](../../README.md#development):

```bash
python examples/offline-report/build.py            # scan, then write reports/*.json and report.html
```

```bash
python examples/offline-report/verify.py           # compare report.html with a fresh adg run
```

```bash
python -m pytest examples/offline-report
```

`build.py` copies a case's `before/` to a temporary folder, applies `change.diff` with `git apply`,
runs the adg command line on the result and renders its JSON. It imports nothing from the
`agent_diff_guard` package.

`verify.py` shares no code with `build.py` or `render.py`. It runs `adg` again, parses the HTML,
rebuilds every finding from what the page shows (text, marked rows, marked columns) and compares it
with the JSON field by field. It also checks each line of code against the files `git apply` writes
and the changed line numbers that `git diff` computes, and that nothing on the page can load a
resource.

## How findings are tied to lines

- Line numbers in the JSON belong to the version after the change, so findings appear only on the
  After side.
- Columns are 1-based Unicode code points and `end_column` is exclusive. The wavy underline covers
  exactly that range.
- The page shows whole files, not only the diff's hunks. A finding can start on an unchanged line
  that the diff does not contain, for example when one argument of a long call changes.

## Limits

- Made for small text diffs. Renames, binary files, mode-only changes, CR line endings and file
  names that git quotes are refused with an error.
- The filters take one value each and are not kept in the address.
- The committed JSON and HTML hold the output of one adg version. A change to a rule's wording or
  behaviour, or to the version number, makes them out of date until `build.py` runs again.
- The repository's CI runs only `tests/`, so it does not run the tests in this folder.
- "No findings" means that no rule matched. It does not prove that the code is correct.

To add a case or change the page, see [CONTRIBUTING.md](CONTRIBUTING.md).
