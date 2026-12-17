"""ADG004: SQL built by string interpolation and passed to an execute-style sink."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit

_METHOD_SINKS = frozenset({"execute", "executemany", "executescript", "raw"})
_FUNCTION_SINKS = frozenset(
    {
        "sqlalchemy.text",
        "sqlalchemy.sql.text",
        "sqlalchemy.sql.expression.text",
        "pandas.read_sql",
        "pandas.read_sql_query",
    }
)


class SqlInjection:
    id: ClassVar[str] = "ADG004"
    name: ClassVar[str] = "sql-injection"
    severity: ClassVar[Severity] = Severity.CRITICAL
    description: ClassVar[str] = (
        "SQL text built with f-strings, %-formatting, .format() or concatenation of runtime values."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for call in ctx.calls:
            for query in _query_arguments(ctx, call):
                resolved = _resolve_local(ctx, query, call)
                if _is_dynamic_string(ctx, resolved):
                    yield RuleHit(
                        call,
                        "SQL is built from runtime values; use bound parameters instead",
                    )
                    break


def _query_arguments(ctx: RuleContext, call: ast.Call) -> list[ast.expr]:
    name = ctx.call_name(call) or ""
    is_sink = name in _FUNCTION_SINKS or (
        isinstance(call.func, ast.Attribute) and call.func.attr in _METHOD_SINKS
    )
    if is_sink:
        first = call.args[0] if call.args else _keyword(call, "sql", "statement", "query")
        return [first] if first is not None else []
    if isinstance(call.func, ast.Attribute) and call.func.attr == "extra":
        where = _keyword(call, "where")
        if isinstance(where, ast.List | ast.Tuple):
            return list(where.elts)
    return []


def _keyword(call: ast.Call, *names: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg in names:
            return keyword.value
    return None


def _resolve_local(ctx: RuleContext, node: ast.expr, call: ast.Call) -> ast.expr:
    if isinstance(node, ast.Name) and node.id not in ctx.module_constants:
        assigned = ctx.last_assignment(node.id, call)
        if assigned is not None:
            return assigned
    return node


def _is_dynamic_string(ctx: RuleContext, node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and not ctx.is_constant_expr(v.value)
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and _is_str(node.left):
        operands = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return not all(ctx.is_constant_expr(o) for o in operands)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = _flatten_add(node)
        fstrings = [p for p in parts if isinstance(p, ast.JoinedStr)]
        if any(_is_dynamic_string(ctx, p) for p in fstrings):
            return True
        others = [p for p in parts if not isinstance(p, ast.JoinedStr)]
        has_text = bool(fstrings) or any(_is_str(p) for p in others)
        return has_text and not all(ctx.is_constant_expr(p) for p in others)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _is_str(node.func.value)
    ):
        args = [*node.args, *(k.value for k in node.keywords)]
        return not all(ctx.is_constant_expr(a) for a in args)
    return False


def _is_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _flatten_add(node: ast.expr) -> list[ast.expr]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [*_flatten_add(node.left), *_flatten_add(node.right)]
    return [node]
