# Changelog

Versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change
the report format or a rule's behaviour.

## 0.2.0 (unreleased)

This entry lists the pull requests prepared for 0.2.0. A line whose pull request is not merged at
release time is removed before tagging.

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
  findings, within a hard per-run budget of calls, tokens and, when prices are set, dollars. It
  cannot add findings. Install with the `[llm]` extra.
  ([#6](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/6))
- A page per rule, `docs/rules/ADG001.md` to `ADG012.md`, with an example, bad and good code and
  known misses. Each SARIF rule's `helpUri` links to its page.
  ([#8](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/8))
- `evals/real/`: 20 public pull requests written by AI coding agents, labelled by hand, and a
  script that reproduces the precision and recall reported in the README.
  ([#9](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/9))
- `adg --version`, package metadata for PyPI, a `py.typed` marker, and a release workflow that
  builds and checks the sdist and wheel and publishes tagged versions through PyPI Trusted
  Publishing.

### Changed

- `adg scan --base` rejects a ref that starts with `-`, contains characters other than letters,
  digits and `_ . / @ ^ ~ -`, is longer than 200 characters, or contains `..`. ([#5](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/5))
- The JSON report has a `verification` key, `null` unless `--llm` was used.
  ([#6](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/6))

## 0.1.0

- Unified diff parser, rules ADG001, ADG002, ADG003, ADG004, ADG006 and ADG010 on the lines a
  diff adds, text, JSON and SARIF 2.1.0 output, `adg scan` and `adg eval` with a labelled
  dataset. ([#1](https://github.com/foxfordkz-cyber/agent-diff-guard/pull/1))
