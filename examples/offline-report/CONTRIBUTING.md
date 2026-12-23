# Contributing to the offline report

Set up the development install from the [main README](../../README.md#development) first. The
commands below run in `examples/offline-report`.

## Files

| Path | Role |
|---|---|
| `cases.json` | Page title and intro; for each case its text, expected gate and expected findings |
| `cases/<id>/before/` | The files before the change |
| `cases/<id>/change.diff` | The change, as `git diff` wrote it |
| `render.py`, `assets/` | JSON and diffs to HTML |
| `build.py` | Runs adg and writes the generated files |
| `verify.py` | Independent check of the page; must not import `render.py` or `build.py` |
| `test_offline_report.py` | Tests, including damaged pages that `verify.py` has to reject |
| `browser_check.js` | Optional check in Chromium |
| `reports/*.json`, `report.html` | **Generated.** Do not edit by hand |

## Add a case

1. Put the base version of the files in `cases/my-case/before/`, with a `pyproject.toml` that has a
   `[project]` table. Without a manifest, adg skips ADG003.

2. Copy it to a scratch repository:

   ```bash
   work=$(mktemp -d) && cp -r cases/my-case/before/. "$work" && git -C "$work" init -q && git -C "$work" add -A
   ```

3. Edit the files in `$work`, then record the change:

   ```bash
   git -C "$work" add -AN && git -C "$work" diff --no-color --no-renames > cases/my-case/change.diff
   ```

4. Add an entry to `cases.json`. Work out `expect` by reading the code, not by copying adg's output:
   it is the check that the case shows what its text says. Each finding is
   `[rule, path, line after the change]`. The build stops if the scan disagrees.

5. Run `python build.py` and look at the page.

Rules for the sample code:

- Write it for this page. No code, names, hosts, keys or data from real projects or people.
- Keep `before/` free of findings and import only the standard library there. Those files are part
  of this repository, so its own lint and its own adg scan read them. Bad code belongs in
  `change.diff`.
- In `cases.json`, text between backticks is shown as code.

## Change the page

- Everything stays in one file: no external fonts, images, scripts or styles, and no requests. The
  page's Content-Security-Policy allows only the style and script whose hashes `render.py` computes,
  so inline `style=` and `onclick=` attributes do not work either.
- Show only values from the JSON, the diff or `cases.json`. If you show a new JSON field, compare it
  in `verify.py` and add a damaged page to `test_verifier_reports_a_changed_page`.
- `render.py` reads JSON with `schema_version` 1.0 and refuses anything else. For a new version, read
  [the schema](../../schemas/audit_report.schema.json) before changing that number.
- Do not rely on colour alone: removed and added lines also have `-` and `+`, and severities are
  written out.
- The page must stay readable without JavaScript.

## Before you open a pull request

```bash
python build.py --check && python verify.py && python -m pytest -q .
```

```bash
ruff check . && ruff format --check .
```

If you changed `render.py` or `assets/`, also run the browser check. It needs Node.js and
[Playwright](https://playwright.dev/) with Chromium, which nothing else here uses:

```bash
node browser_check.js --shots /tmp/offline-report-shots
```

From the repository root, check that the new files do not trip the repository's own scan:

```bash
git add -N examples/offline-report && adg scan --base main
```

Commit the regenerated `reports/*.json` and `report.html` together with the change that caused them.
