"""ADG007: a database query per loop iteration that depends on the loop variable."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, dotted_name, iter_function_body

_DJANGO_METHODS = frozenset({"get", "filter", "exclude", "first", "last", "count", "exists", "all"})
_SESSION_METHODS = frozenset({"query", "execute", "scalar", "scalars", "get"})
_SESSION_NAME = re.compile(r"(?:^|_)(?:session|db)$")
_CONNECTION_NAME = re.compile(r"(?:^|_)(?:conn|connection|pool|db)$")
_HTTP_CLIENTS = frozenset(
    {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient"}
)

Comprehension = ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp


class OrmNPlusOne:
    id: ClassVar[str] = "ADG007"
    name: ClassVar[str] = "orm-n-plus-one"
    severity: ClassVar[Severity] = Severity.MEDIUM
    description: ClassVar[str] = (
        "A query executed once per loop iteration; fetch in bulk or eager-load instead."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for node in ast.walk(ctx.module):
            if isinstance(node, ast.For | ast.AsyncFor):
                if _is_literal_iterable(node.iter):
                    continue
                dependent = _dependent_names(node.target, node.body)
                yield from _query_hits(ctx, _walk_shallow(node.body), dependent)
            elif isinstance(node, Comprehension):
                if any(_is_literal_iterable(g.iter) for g in node.generators):
                    continue
                dependent = {n for g in node.generators for n in _names(g.target)}
                elements: list[ast.AST] = (
                    [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
                )
                elements.extend(cond for g in node.generators for cond in g.ifs)
                yield from _query_hits(ctx, _walk_shallow(elements), dependent)


def _walk_shallow(roots: list[ast.stmt] | list[ast.AST]) -> list[ast.AST]:
    """Every node under ``roots`` without entering nested functions, lambdas or classes."""
    holder = ast.Module(body=[], type_ignores=[])
    holder.body = list(roots)  # type: ignore[arg-type]
    return list(iter_function_body(holder))


def _query_hits(ctx: RuleContext, body: list[ast.AST], dependent: set[str]) -> Iterator[RuleHit]:
    for node in body:
        if isinstance(node, ast.Call) and _is_query(ctx, node) and _references(node, dependent):
            yield RuleHit(
                node, "query runs once per loop iteration (N+1); batch it before the loop"
            )


def _is_query(ctx: RuleContext, call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute):
        return False
    chain = dotted_name(func.value) or ""
    if func.attr in _DJANGO_METHODS and _has_objects_manager(func.value):
        return True
    receiver = chain.rsplit(".", 1)[-1]
    if func.attr in _SESSION_METHODS and _SESSION_NAME.search(receiver):
        return ctx.bound_constructor(func.value) not in _HTTP_CLIENTS
    return (
        func.attr.startswith("fetch")
        and bool(_CONNECTION_NAME.search(receiver))
        and isinstance(ctx.parents.get(call), ast.Await)
    )


def _has_objects_manager(node: ast.AST) -> bool:
    while True:
        if isinstance(node, ast.Attribute):
            if node.attr == "objects":
                return True
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return False


def _references(call: ast.Call, names: set[str]) -> bool:
    return any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(call))


def _dependent_names(target: ast.AST, body: list[ast.stmt]) -> set[str]:
    """Loop targets plus names assigned (in the body) from expressions that use them."""
    names = set(_names(target))
    assignments: list[tuple[ast.AST, ast.AST]] = []
    for stmt in body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Assign):
                assignments.extend((t, node.value) for t in node.targets)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                assignments.append((node.target, node.value))
    changed = True
    while changed:
        changed = False
        for tgt, value in assignments:
            if any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(value)):
                for name in _names(tgt):
                    if name not in names:
                        names.add(name)
                        changed = True
    return names


def _names(target: ast.AST) -> list[str]:
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]


def _is_literal_iterable(node: ast.AST) -> bool:
    return isinstance(node, ast.Tuple | ast.List | ast.Set) and all(
        isinstance(e, ast.Constant) for e in node.elts
    )
