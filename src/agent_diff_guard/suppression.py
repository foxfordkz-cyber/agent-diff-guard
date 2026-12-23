"""Inline suppressions: `# adg: ignore[ADG004] reason="column comes from an enum"`.

The comment goes on the line a finding points at, or alone on the line above it. It names the rules
it silences and must say why: without a reason it is not applied, and the finding says so. A
suppressed finding stops counting towards the gate but stays in the report (`suppressed`), so an
agent that silences the check does it in plain sight.
"""

from __future__ import annotations

import io
import re
import tokenize
from dataclasses import dataclass

_COMMENT = re.compile(
    r"#\s*adg:\s*ignore\[(?P<rules>[A-Z0-9,\s]+)\](?:\s*reason\s*=\s*(?P<q>[\"'])(?P<reason>.*?)(?P=q))?"
)


@dataclass(frozen=True)
class Ignore:
    rules: frozenset[str]
    reason: str  # empty when the author gave none


def _comments(text: str) -> dict[int, tuple[str, bool]]:
    """line -> (comment, whether it is alone on the line)."""
    out: dict[int, tuple[str, bool]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text, newline=None).readline):  # lines as `ast` counts them
            if tok.type == tokenize.COMMENT:
                out[tok.start[0]] = (tok.string, not tok.line[: tok.start[1]].strip())
    except (tokenize.TokenError, SyntaxError):
        pass  # a file with a syntax error keeps the comments read before it
    return out


def ignores(text: str) -> dict[int, Ignore]:
    """line -> the suppression that applies to findings starting on that line."""
    if not _COMMENT.search(text):  # nearly every file: skip tokenizing
        return {}
    comments = _comments(text)
    out: dict[int, Ignore] = {}
    for line, (comment, alone) in sorted(comments.items()):
        if not (m := _COMMENT.search(comment)):
            continue
        target = line
        if alone:
            target += 1
            while target in comments and comments[target][1]:  # further comment lines in between
                target += 1
        rules = frozenset(r.strip() for r in m["rules"].split(",") if r.strip())
        reason = (m["reason"] or "").strip()
        if target in out:  # one above and one on the line: both apply
            rules, reason = rules | out[target].rules, reason or out[target].reason
        out[target] = Ignore(rules, reason)
    return out
