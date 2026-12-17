#!/usr/bin/env bash
# Run `adg scan` for the composite action in action.yml.
# Inputs come from the environment (never interpolated into this script):
#   ADG_BASE        base ref or SHA; the action defaults it to the pull request's base SHA
#   ADG_FAIL_ON     critical | high | medium | low
#   ADG_SARIF       path of the SARIF file to write (default: $RUNNER_TEMP/agent-diff-guard.sarif)
#   ADG_ROOT        repository root (default .)
# Writes `exit-code` and `sarif-file` to $GITHUB_OUTPUT when that is set.
# Exit status: 0 always when the scan ran (the gate is applied by a later step, after the SARIF
# upload), 2 when it could not run.
set -uo pipefail

out() { if [ -n "${GITHUB_OUTPUT:-}" ]; then printf '%s=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"; fi; }

root="${ADG_ROOT:-.}"
base="${ADG_BASE:-}"
if [ -z "$base" ]; then
  echo "::error::agent-diff-guard: no base. Run on pull_request, or set the 'base' input to a ref or SHA."
  exit 2
fi
case "$base" in -*) echo "::error::agent-diff-guard: invalid base: $base"; exit 2 ;; esac

if ! git -C "$root" merge-base "$base" HEAD > /dev/null 2>&1; then
  if [ "$(git -C "$root" rev-parse --is-shallow-repository 2>/dev/null)" = "true" ]; then
    echo "::error::agent-diff-guard: '$base' and HEAD have no common commit in this shallow clone. Use actions/checkout with 'fetch-depth: 0'."
  else
    echo "::error::agent-diff-guard: cannot find a merge base between '$base' and HEAD."
  fi
  exit 2
fi

sarif="${ADG_SARIF:-${RUNNER_TEMP:-.}/agent-diff-guard.sarif}"
adg scan --root "$root" --base "$base" --fail-on "${ADG_FAIL_ON:-high}" --format sarif --output "$sarif"
code=$?
if [ "$code" -eq 0 ] || [ "$code" -eq 1 ]; then
  adg scan --root "$root" --base "$base" --fail-on "${ADG_FAIL_ON:-high}" --format text || true
  out exit-code "$code"
  out sarif-file "$sarif"
  exit 0
fi
echo "::error::agent-diff-guard: adg scan failed (exit $code)."
exit 2
