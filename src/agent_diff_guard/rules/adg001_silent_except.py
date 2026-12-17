"""ADG001: broad exception handlers whose body does nothing."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, dotted_name

_BROAD = frozenset({"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"})


class SilentExcept:
    id: ClassVar[str] = "ADG001"
    name: ClassVar[str] = "silent-except"
    severity: ClassVar[Severity] = Severity.MEDIUM
    description: ClassVar[str] = (
        "A bare/broad except whose body is only pass, ..., continue or a string hides failures."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for node in ast.walk(ctx.module):
            if (
                isinstance(node, ast.ExceptHandler)
                and _is_broad(node.type)
                and _is_silent(node.body)
            ):
                caught = "bare except" if node.type is None else f"except {ast.unparse(node.type)}"
                yield RuleHit(
                    node, f"{caught} silently swallows every error; log, re-raise or narrow it"
                )


def _is_broad(exc_type: ast.expr | None) -> bool:
    if exc_type is None:
        return True
    if isinstance(exc_type, ast.Tuple):
        return any(_is_broad(element) for element in exc_type.elts)
    return dotted_name(exc_type) in _BROAD


def _is_silent(body: list[ast.stmt]) -> bool:
    return all(
        isinstance(stmt, ast.Pass | ast.Continue)
        or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
        for stmt in body
    )
