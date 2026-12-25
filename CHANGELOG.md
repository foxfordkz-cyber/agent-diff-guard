# Changelog

Versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change
the report format or a rule's behaviour.

## 0.2.0 (unreleased)

### Added

- Rules ADG005 (SSRF), ADG007 (ORM query in a loop), ADG008 (unbounded external call),
  ADG009 (mutable default or shared state), ADG011 (dead or shadowed code) and
  ADG012 (prompt-injection sink). ([#4](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/4))
- Files that `ast` cannot parse (an edit in progress, syntax newer than the running Python) are
  scanned after tree-sitter locates the broken statements and blanks them. The skipped lines are
  reported, and findings from such files carry lower confidence.
  ([#2](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/2))
- A composite GitHub Action that scans the pull request diff and uploads SARIF to code scanning,
  and a workflow that runs it on this repository's own pull requests.
  ([#3](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/3))
- `adg mcp`: an MCP server with the tools `scan_diff`, `explain_rule` and `list_rules`, limited to
  repositories under the roots given with `--allow-root`. Install with the `[mcp]` extra.
  ([#5](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/5))
- `adg scan --llm`: an optional verifier that asks a model to confirm or downgrade uncertain
  findings, within a per-run budget of calls, tokens and, when prices are set, dollars, checked before
  each call. It cannot add findings and is never asked about ADG003 or ADG006. Install with the `[llm]` extra.
  ([#6](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/6))
- A page per rule, `docs/rules/ADG001.md` to `ADG012.md`, with an example, bad and good code and
  known misses. Each SARIF rule's `helpUri` links to its page.
  ([#8](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/8))
- `evals/real/`: 20 public pull requests written by AI coding agents, labelled by hand, and a
  script that reproduces the precision and recall reported in the README.
  ([#9](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/9))
- `# adg: ignore[ADG004] reason="..."` accepts a finding. It needs a reason, stops counting for the
  gate and stays listed as `suppressed` in the text and JSON reports.
- `evals/real/report.py --check` recomputes the published real-world numbers offline and fails on a
  missing, partial or malformed snapshot.
- `evals/corpus/`: 76 pinned PyPI packages, a labelled sample of findings, and a script that reproduces
  the precision reported in the README.
- `evals/pull_requests/`: 60 merged pull requests of 20 projects with every finding labelled, and `evals/mistakes/`: 25
  mistakes written without knowledge of the rules, to count what is missed.
- `adg demo`: scans a small bad diff that ships with the package, to show what a report looks like. The
  picture in the README is drawn from its output by `scripts/render_demo.py`.
- `adg --version`, package metadata for PyPI, a `py.typed` marker, and a release workflow that
  builds and checks the sdist and wheel and publishes tagged versions through PyPI Trusted
  Publishing.

### Changed

- ADG003 reads the manifests of every directory from the file up to the repository root, including
  `setup.py` (parsed, not run), `setup.cfg`, `tox.ini`, `Pipfile`, conda files and PEP 723 blocks, and
  stays silent when dependencies are computed. It tells an undeclared real package from an unknown name.
- ADG004, ADG006, ADG007, ADG009, ADG010 and ADG011 skip patterns that the package sample showed to be
  harmless. Findings in test code are one severity level milder.
- `adg scan --base` rejects a ref that starts with `-`, contains characters other than letters,
  digits and `_ . / @ ^ ~ -`, is longer than 200 characters, or contains `..`. ([#5](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/5))
- A changed Python file that cannot be analysed fails the gate (exit 1), whatever `--fail-on` is: a wrong
  `--root`, a file that is not the version in the diff, a binary diff, or an expression CPython refuses.
- The JSON report has a `verification` key, `null` unless `--llm` was used.
  ([#6](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/6))

### Fixed

- `adg scan --base` no longer skips files, with exit code 0, when the user's git config sets
  `diff.noprefix` or `diff.mnemonicPrefix`, or when `--root` is a subdirectory.
- `adg scan --base` no longer skips a `.py` file that `.gitattributes` or the user's attributes file marks as
  binary, that holds a null byte, or that was renamed from another extension.
- A lone carriage return no longer shifts line numbers, which hid findings on added lines.
- A byte order mark, a broken or deeply nested manifest or one deeply nested expression no longer loses the
  other files or the run.
- A secret with escapes, or quoted by another rule on the same line, no longer appears in reports.
- Terminal control characters in scanned text are shown as escapes, and an error about a malformed diff no
  longer quotes the line.
- Private keys are redacted from what `--llm` sends even when they span several lines, start above the
  lines that are sent, or have no finding because the diff did not touch them. So are other secrets, in
  whatever form the literal is written, and those in comments, docstrings and file names.
- `adg scan > report.txt` no longer stops with an error when a path or a snippet holds characters that the output
  encoding lacks, which is usual on Windows: the text report shows them as escapes.
- The MCP server does not list directories that a symlink places outside `repo_path`, at any depth, and runs
  no program that the scanned repository's git config or hooks name.
- A change that only deletes lines is no longer skipped: deleting a `timeout=5,` line, a `Loader=` argument or a check
  of a URL's host is reported on the unchanged code that it protected.
- ADG003 finds first-party packages up to five directories down (was three), accepts names that differ only in
  separators (`zxingcpp`, zxing-cpp), and knows the modules of openai-agents, django-filter and nvidia-ml-py. These
  were 31 of the 35 wrong findings in the new sample, `evals/releases/`.
- In sample input for tests (`tests/data/`, `testdata/`) only secrets are reported: a formatter's test case can hold the
  same function twice.
- ADG003 does not hold vendored copies of other projects (`_vendor/`, `third_party/`) to the project's own manifest,
  and knows that `tlz` comes with toolz.
- ADG006 sees a key written into an item (`session.headers["X-Api-Key"] = "..."`) and names with `signing_key` or
  `encryption_key`.
- ADG005, ADG009 and ADG012 recognise a FastAPI dependency by its parameters and a Django view by its decorators, also
  when another file registers it.
- ADG007 reports queries through a related manager with a name of its own (`team.tickets.filter(...).count()`) when the
  loop runs over `Model.objects...`.
- `adg scan` says so when the diff changes no Python file, instead of only `gate: PASS`, and `adg eval` without
  its dataset names the missing file instead of printing a traceback.

## 0.1.0

- Unified diff parser, rules ADG001, ADG002, ADG003, ADG004, ADG006 and ADG010 on the lines a
  diff adds, text, JSON and SARIF 2.1.0 output, `adg scan` and `adg eval` with a labelled
  dataset. ([#1](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/1))
