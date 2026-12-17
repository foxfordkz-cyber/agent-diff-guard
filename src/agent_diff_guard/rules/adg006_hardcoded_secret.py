"""ADG006: credentials written as string literals."""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, dotted_name

_SECRET_NAME = re.compile(
    r"(?i)(secret|token|api[_-]?key|passw(or)?d|private[_-]?key|access[_-]?key|client[_-]?secret)"
)
_SAFE_NAME_SUFFIX = re.compile(r"(?i)_(url|uri|path|file|name|header|field|env|var)$")
_KNOWN_PREFIXES = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bxox[bap]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
)
_PLACEHOLDER_WORDS = ("example", "changeme", "dummy", "placeholder", "your", "xxx", "redacted")
_PLACEHOLDER_CHARS = ("<", "{", "$")
_MIN_LENGTH = 16
_MIN_ENTROPY = 3.5


class HardcodedSecret:
    id: ClassVar[str] = "ADG006"
    name: ClassVar[str] = "hardcoded-secret"
    severity: ClassVar[Severity] = Severity.CRITICAL
    description: ClassVar[str] = "A credential-like string literal is committed to source."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        reported: set[int] = set()
        for name, value in _named_literals(ctx.module):
            if (
                _SECRET_NAME.search(name)
                and not _SAFE_NAME_SUFFIX.search(name)
                and isinstance(value.value, str)
                and _looks_secret(value.value)
            ):
                reported.add(id(value))
                yield RuleHit(
                    value, f"hardcoded credential in '{name}'; load it from the environment"
                )
        for node in ast.walk(ctx.module):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in reported
                and any(p.search(node.value) for p in _KNOWN_PREFIXES)
                and not _is_placeholder(node.value)
            ):
                yield RuleHit(node, "string literal matches a known credential format")


def _named_literals(module: ast.Module) -> Iterator[tuple[str, ast.Constant]]:
    for node in ast.walk(module):
        pairs: list[tuple[str | None, ast.expr | None]] = []
        if isinstance(node, ast.Assign):
            pairs = [(dotted_name(t), node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign):
            pairs = [(dotted_name(node.target), node.value)]
        elif isinstance(node, ast.keyword):
            pairs = [(node.arg, node.value)]
        elif isinstance(node, ast.Dict):
            pairs = [
                (k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None, v)
                for k, v in zip(node.keys, node.values, strict=True)
            ]
        for name, value in pairs:
            if name and isinstance(value, ast.Constant) and isinstance(value.value, str):
                yield name, value


def _looks_secret(value: str) -> bool:
    if len(value) < _MIN_LENGTH or _is_placeholder(value):
        return False
    if "://" in value or value.startswith(("/", "./", "~")) or any(c.isspace() for c in value):
        return False
    return _entropy(value) >= _MIN_ENTROPY


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(w in lowered for w in _PLACEHOLDER_WORDS) or any(
        c in value for c in _PLACEHOLDER_CHARS
    )


def _entropy(value: str) -> float:
    counts = Counter(value)
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values())
