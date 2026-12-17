"""ADG011: functions whose body is only a placeholder."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import (
    FunctionNode,
    RuleContext,
    RuleHit,
    dotted_name,
    is_type_checking_block,
)

_EXEMPT_DECORATORS = frozenset({"abstractmethod", "overload"})
_INTERFACE_BASES = frozenset({"Protocol", "ABC"})


class DeadStub:
    id: ClassVar[str] = "ADG011"
    name: ClassVar[str] = "dead-stub"
    severity: ClassVar[Severity] = Severity.MEDIUM
    description: ClassVar[str] = "Function body is only pass, ..., or raise NotImplementedError."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for func in ctx.functions:
            if not _is_stub_body(func.body) or _is_exempt(ctx, func):
                continue
            yield RuleHit(
                func,
                f"{func.name}() is a placeholder with no implementation; implement it or remove it",
            )


def _is_stub_body(body: list[ast.stmt]) -> bool:
    if (
        len(body) > 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return stmt.value.value is Ellipsis
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        exc = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
        return _last(dotted_name(exc)) == "NotImplementedError"
    return False


def _is_exempt(ctx: RuleContext, func: FunctionNode) -> bool:
    for decorator in func.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _last(dotted_name(target)) in _EXEMPT_DECORATORS:
            return True
    if any(is_type_checking_block(a) for a in ctx.ancestors(func)):
        return True
    parent = ctx.parents.get(func)
    if isinstance(parent, ast.ClassDef):
        bases = {_last(dotted_name(_unsubscript(b))) for b in parent.bases}
        if bases & _INTERFACE_BASES:
            return True
        for keyword in parent.keywords:
            if keyword.arg == "metaclass" and _last(dotted_name(keyword.value)) == "ABCMeta":
                return True
    return False


def _unsubscript(node: ast.expr) -> ast.expr:
    return node.value if isinstance(node, ast.Subscript) else node


def _last(name: str | None) -> str | None:
    return name.rsplit(".", 1)[-1] if name else None
