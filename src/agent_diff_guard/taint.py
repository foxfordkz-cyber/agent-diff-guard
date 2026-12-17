"""Intra-procedural taint for ADG005 and ADG012: which expressions in one function carry outside text.

Sources: the parameters of a request handler (as `frameworks.request_handlers` finds them), the
request object (`flask.request`, a parameter annotated `Request`/`HttpRequest`) and, for ADG012 only,
HTTP response bodies and vector-store search results. Taint flows through
assignments, f-strings, `+`, `%`, `.format()`, `join`, containers, subscripts, attributes and any
call that receives a tainted argument; `int()`, `float()`, `bool()`, `len()` and comparisons stop it.

The analysis is flow-insensitive (a name is tainted if any assignment to it in the function is) and
stops at the function boundary. It misses: values that reach a sink through another function,
including a helper in the same module; values stored on `self` or module state and read back; and
handlers registered in a way `frameworks` does not recognise. A validator in another module looks
like any other call, so a value it returns stays tainted.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from agent_diff_guard.frameworks import DEPENDENCY_MARKERS, DJANGO_REQUEST, Function

if TYPE_CHECKING:
    from agent_diff_guard.detectors import Module

REQUEST_TYPES = {"fastapi.Request", "starlette.requests.Request", *DJANGO_REQUEST}
REQUEST_SERVER_ATTRS = {"app", "state", "method", "user", "scope"}  # set by the server, not the client
CONSTANT_LIKE = {
    "int",
    "float",
    "bool",
    "complex",
    "None",
    "uuid.UUID",
    "datetime.date",
    "datetime.datetime",
    "datetime.time",
    "datetime.timedelta",
    "decimal.Decimal",
    "pydantic.PositiveInt",
    "pydantic.NonNegativeInt",
}
NOT_INPUT_PREFIXES = ("sqlalchemy.", "fastapi.BackgroundTasks", "fastapi.Response", "starlette.responses.")
CASTS = {"int", "float", "bool", "len", "builtins.int", "builtins.float", "builtins.bool", "builtins.len"}
HTTP_PREFIXES = ("requests.", "httpx.", "aiohttp.", "urllib.request.", "urllib3.")
SEARCHES = {
    "similarity_search",
    "similarity_search_with_score",
    "max_marginal_relevance_search",
    "get_relevant_documents",
}
ENUM_BASES = {"enum.Enum", "enum.IntEnum", "enum.StrEnum", "enum.Flag", "enum.IntFlag"}
CONTAINER_WRITES = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft"}


def _params(fn: Function) -> list[tuple[ast.arg, ast.expr | None]]:
    a = fn.args
    positional = [*a.posonlyargs, *a.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    return [*zip(positional, defaults, strict=True), *zip(a.kwonlyargs, a.kw_defaults, strict=True)]


def _enum_classes(m: Module) -> set[str]:
    return {
        c.name for c in m.tree.body if isinstance(c, ast.ClassDef) and any(m.qualname(b) in ENUM_BASES for b in c.bases)
    }


def _is_dependency(m: Module, expr: ast.expr | None) -> bool:
    return isinstance(expr, ast.Call) and m.qualname(expr.func) in DEPENDENCY_MARKERS


def _not_input(m: Module, annotation: ast.expr | None, enums: set[str]) -> bool:
    """A parameter type that cannot carry free text, or that the framework injects."""
    if annotation is None:
        return False
    if isinstance(annotation, ast.Subscript):
        base = m.qualname(annotation.value) or ""
        parts = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
        if base.endswith("Annotated"):
            return _not_input(m, parts[0], enums) or any(_is_dependency(m, p) for p in parts[1:])
        if base.endswith("Literal"):
            return True
        if base.endswith("Optional"):
            return _not_input(m, parts[0], enums)
        return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _not_input(m, annotation.left, enums) and _not_input(m, annotation.right, enums)
    if isinstance(annotation, ast.Constant) and annotation.value is None:
        return True
    name = m.qualname(annotation) or ""
    return name in CONSTANT_LIKE or name in enums or name.startswith(NOT_INPUT_PREFIXES)


@dataclass
class Taint:
    m: Module
    fn: Function
    handler: bool
    body: list[ast.AST]  # the function's nodes, nested defs excluded
    external_text: bool = False  # HTTP responses and vector-store results are sources too (ADG012)
    clients: dict[str, str] = field(default_factory=dict)  # names bound to clients, from ADG008's `_clients`
    names: set[str] = field(default_factory=set)
    requests: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        enums = _enum_classes(self.m)
        for i, (arg, default) in enumerate(_params(self.fn)):
            typed = arg.annotation is not None and self.m.qualname(arg.annotation) in REQUEST_TYPES
            if typed or (self.handler and i == 0 and arg.arg == "request"):
                self.requests.add(arg.arg)
            elif self.handler and not (_is_dependency(self.m, default) or _not_input(self.m, arg.annotation, enums)):
                self.names.add(arg.arg)
        self.names |= self.requests
        self.clients = {k: v for k, v in self.clients.items() if v.startswith(HTTP_PREFIXES)}
        flows = list(_flows(self.body))
        changed = True
        while changed:
            changed = False
            for targets, value in flows:
                fresh = targets - self.names
                if fresh and self.tainted(value):
                    self.names |= fresh
                    changed = True

    def _is_request(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in self.requests or self.m.qualname(expr) == "flask.request"
        return False

    def _is_external_read(self, call: ast.Call) -> bool:
        if not self.external_text:
            return False
        if isinstance(call.func, ast.Attribute) and call.func.attr in SEARCHES:
            return True
        root = call.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name) and root.id in self.clients:
            return True
        return (self.m.qualname(call.func) or "").startswith(HTTP_PREFIXES)

    def tainted(self, expr: ast.AST | None) -> bool:
        if expr is None or isinstance(expr, ast.Constant | ast.Compare | ast.Lambda):
            return False
        if isinstance(expr, ast.Name):
            return expr.id in self.names or self._is_request(expr)
        if isinstance(expr, ast.Attribute):
            if self._is_request(expr.value) and expr.attr in REQUEST_SERVER_ATTRS:
                return False
            return self.tainted(expr.value)
        if isinstance(expr, ast.Subscript):
            return self.tainted(expr.value)
        if isinstance(expr, ast.Call):
            if self.m.qualname(expr.func) in CASTS:
                return False
            if self._is_external_read(expr):
                return True
            receiver = expr.func.value if isinstance(expr.func, ast.Attribute) else None
            args = [*expr.args, *(k.value for k in expr.keywords)]
            return self.tainted(receiver) or any(self.tainted(a) for a in args)
        if isinstance(expr, ast.comprehension):
            return self.tainted(expr.iter)
        return any(self.tainted(c) for c in ast.iter_child_nodes(expr) if isinstance(c, ast.expr | ast.comprehension))


def _target_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Tuple | ast.List):
        return set().union(*(_target_names(e) for e in target.elts))
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    if isinstance(target, ast.Subscript | ast.Attribute):
        base = target.value
        while isinstance(base, ast.Subscript | ast.Attribute):
            base = base.value
        return {base.id} if isinstance(base, ast.Name) else set()  # `d[k] = x` taints `d`
    return set()


def _flows(body: list[ast.AST]) -> Iterator[tuple[set[str], ast.expr]]:
    """(names written, value) for every assignment-like node in the function body."""
    for node in body:
        if isinstance(node, ast.Assign):
            yield set().union(*(_target_names(t) for t in node.targets)), node.value
        elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr) and node.value is not None:
            yield _target_names(node.target), node.value
        elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
            yield _target_names(node.target), node.iter
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                if item.optional_vars is not None:
                    yield _target_names(item.optional_vars), item.context_expr
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in CONTAINER_WRITES
            and node.args
        ):
            for arg in node.args:
                yield _target_names(node.func.value), arg
