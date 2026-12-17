"""Rule protocol, per-file context and shared AST helpers (import aliases, constants, taint)."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import ClassVar, Protocol

from agent_diff_guard.models import Severity
from agent_diff_guard.project import ProjectContext

__all__ = [
    "FunctionNode",
    "Rule",
    "RuleContext",
    "RuleHit",
    "TaintTracker",
    "dotted_name",
    "is_type_checking_block",
    "iter_function_body",
]

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

_ROUTE_DECORATORS = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route", "head", "options"}
)
_REQUEST_ATTRS = frozenset(
    {
        "args",
        "form",
        "json",
        "values",
        "data",
        "files",
        "headers",
        "cookies",
        "GET",
        "POST",
        "query_params",
        "path_params",
        "get_json",
        "body",
        "query",
    }
)
_NON_INPUT_PARAMS = frozenset({"self", "cls", "request", "db", "session", "background_tasks"})
_PASSTHROUGH_METHODS = frozenset(
    {"strip", "lstrip", "rstrip", "lower", "upper", "get", "format", "decode", "encode", "replace"}
)
_UPPER_CONSTANT = re.compile(r"^_?[A-Z][A-Z0-9_]*$")


@dataclass(frozen=True, slots=True)
class RuleHit:
    """A rule's report: ``node`` is the anchor; ``scope`` (default: anchor) sets diff scope."""

    node: ast.AST
    message: str
    scope: ast.AST | None = None


class Rule(Protocol):
    id: ClassVar[str]
    name: ClassVar[str]
    severity: ClassVar[Severity]
    description: ClassVar[str]

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]: ...


def dotted_name(node: ast.AST) -> str | None:
    """``a.b.c`` for a Name/Attribute chain, else ``None``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def is_type_checking_block(node: ast.AST) -> bool:
    return isinstance(node, ast.If) and dotted_name(node.test) in {
        "TYPE_CHECKING",
        "typing.TYPE_CHECKING",
    }


def iter_function_body(func: ast.AST) -> Iterator[ast.AST]:
    """Walk a function body without entering nested functions, lambdas or classes."""
    stack: list[ast.AST] = [n for n in reversed(getattr(func, "body", [])) if not _opens_scope(n)]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(c for c in reversed(list(ast.iter_child_nodes(node))) if not _opens_scope(c))


def _opens_scope(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef)


@dataclass
class RuleContext:
    path: str
    module: ast.Module
    source_lines: tuple[str, ...]
    project: ProjectContext
    _taint: dict[int, TaintTracker] = field(default_factory=dict, repr=False)

    # --- tree navigation -------------------------------------------------------------

    @cached_property
    def parents(self) -> Mapping[ast.AST, ast.AST]:
        result: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(self.module):
            for child in ast.iter_child_nodes(parent):
                result[child] = parent
        return result

    def ancestors(self, node: ast.AST) -> Iterator[ast.AST]:
        current = self.parents.get(node)
        while current is not None:
            yield current
            current = self.parents.get(current)

    def enclosing_function(self, node: ast.AST) -> FunctionNode | None:
        for ancestor in self.ancestors(node):
            if isinstance(ancestor, ast.FunctionDef | ast.AsyncFunctionDef):
                return ancestor
        return None

    @cached_property
    def functions(self) -> tuple[FunctionNode, ...]:
        return tuple(
            n
            for n in ast.walk(self.module)
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        )

    @cached_property
    def calls(self) -> tuple[ast.Call, ...]:
        return tuple(n for n in ast.walk(self.module) if isinstance(n, ast.Call))

    # --- names -----------------------------------------------------------------------

    @cached_property
    def import_aliases(self) -> Mapping[str, str]:
        """Local name -> fully qualified name, from every import in the module."""
        aliases: dict[str, str] = {}
        for node in ast.walk(self.module):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        aliases[alias.asname] = alias.name
                    else:
                        top = alias.name.split(".", 1)[0]
                        aliases[top] = top
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for alias in node.names:
                    if alias.name != "*":
                        aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        return aliases

    def qualified_name(self, node: ast.AST) -> str | None:
        """Resolve a dotted name through import aliases (``rq.get`` -> ``requests.get``)."""
        name = dotted_name(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        resolved = self.import_aliases.get(head)
        if resolved is None:
            return name
        return f"{resolved}.{rest}" if rest else resolved

    def call_name(self, call: ast.Call) -> str | None:
        return self.qualified_name(call.func)

    @cached_property
    def instance_bindings(self) -> Mapping[str, str]:
        """Dotted target -> constructor, for ``x = pkg.Cls(...)`` and ``with pkg.Cls() as x``."""
        bindings: dict[str, str] = {}
        for node in ast.walk(self.module):
            pairs: list[tuple[ast.AST, ast.AST]] = []
            if isinstance(node, ast.Assign):
                pairs = [(target, node.value) for target in node.targets]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                pairs = [(node.target, node.value)]
            elif isinstance(node, ast.With | ast.AsyncWith):
                pairs = [
                    (item.optional_vars, item.context_expr)
                    for item in node.items
                    if item.optional_vars is not None
                ]
            for target, value in pairs:
                if isinstance(value, ast.Await):
                    value = value.value
                target_name = dotted_name(target)
                if target_name and isinstance(value, ast.Call):
                    constructor = self.call_name(value)
                    if constructor:
                        bindings[target_name] = constructor
        return bindings

    def bound_constructor(self, node: ast.AST) -> str | None:
        name = dotted_name(node)
        return self.instance_bindings.get(name) if name else None

    @cached_property
    def module_constants(self) -> Mapping[str, str]:
        """UPPER_CASE module-level names assigned exactly once to a string literal."""
        counts: dict[str, int] = {}
        values: dict[str, str] = {}
        for stmt in self.module.body:
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(stmt, ast.Assign):
                targets, value = stmt.targets, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets, value = [stmt.target], stmt.value
            for target in targets:
                if isinstance(target, ast.Name):
                    counts[target.id] = counts.get(target.id, 0) + 1
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        values[target.id] = value.value
        return {
            name: text
            for name, text in values.items()
            if counts[name] == 1 and _UPPER_CONSTANT.match(name)
        }

    def is_constant_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return True
        return isinstance(node, ast.Name) and node.id in self.module_constants

    def last_assignment(self, name: str, before: ast.AST) -> ast.expr | None:
        """Most recent ``name = <expr>`` in the same function (or module) before ``before``."""
        scope: ast.AST = self.enclosing_function(before) or self.module
        line = getattr(before, "lineno", 0)
        best: tuple[int, ast.expr] | None = None
        nodes = iter_function_body(scope) if scope is not self.module else iter(self.module.body)
        for node in nodes:
            if not isinstance(node, ast.Assign | ast.AnnAssign) or node.value is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            matches = any(isinstance(t, ast.Name) and t.id == name for t in targets)
            if matches and node.lineno < line and (best is None or node.lineno >= best[0]):
                best = (node.lineno, node.value)
        return best[1] if best else None

    # --- taint -----------------------------------------------------------------------

    def taint(self, func: FunctionNode) -> TaintTracker:
        key = id(func)
        if key not in self._taint:
            self._taint[key] = TaintTracker(self, func)
        return self._taint[key]

    def snippet(self, node: ast.AST) -> str:
        line = getattr(node, "lineno", 0)
        if 1 <= line <= len(self.source_lines):
            return self.source_lines[line - 1].strip()
        return ""


class TaintTracker:
    """Intra-function taint from web-request inputs (ARCHITECTURE_SPEC.md, shared definitions)."""

    def __init__(self, ctx: RuleContext, func: FunctionNode) -> None:
        self.ctx = ctx
        self.func = func
        self.tainted: set[str] = set(self._route_params())
        self._propagate()

    def _route_params(self) -> list[str]:
        if not any(self._is_route_decorator(d) for d in self.func.decorator_list):
            return []
        args = self.func.args
        params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        defaults: dict[str, ast.expr] = {}
        positional = [*args.posonlyargs, *args.args]
        for param, default in zip(
            positional[len(positional) - len(args.defaults) :], args.defaults, strict=True
        ):
            defaults[param.arg] = default
        for param, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            if kw_default is not None:
                defaults[param.arg] = kw_default
        names: list[str] = []
        for param in params:
            if param.arg in _NON_INPUT_PARAMS:
                continue
            param_default = defaults.get(param.arg)
            if isinstance(param_default, ast.Call) and (
                dotted_name(param_default.func) or ""
            ).endswith("Depends"):
                continue
            names.append(param.arg)
        return names

    @staticmethod
    def _is_route_decorator(decorator: ast.expr) -> bool:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        return isinstance(target, ast.Attribute) and target.attr in _ROUTE_DECORATORS

    def _propagate(self) -> None:
        assignments: list[tuple[list[ast.expr], ast.expr]] = []
        for node in iter_function_body(self.func):
            if isinstance(node, ast.Assign):
                assignments.append((node.targets, node.value))
            elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
                if node.value is not None:
                    assignments.append(([node.target], node.value))
            elif isinstance(node, ast.For | ast.AsyncFor):
                assignments.append(([node.target], node.iter))
        changed = True
        while changed:
            changed = False
            for targets, value in assignments:
                if not self.is_tainted(value):
                    continue
                for target in targets:
                    for name in _target_names(target):
                        if name not in self.tainted:
                            self.tainted.add(name)
                            changed = True

    def is_tainted(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Attribute):
            return _is_request_source(node) or self.is_tainted(node.value)
        if isinstance(node, ast.Subscript):
            return self.is_tainted(node.value)
        if isinstance(node, ast.Await | ast.Starred | ast.FormattedValue):
            return self.is_tainted(node.value)
        if isinstance(node, ast.JoinedStr):
            return any(self.is_tainted(v) for v in node.values)
        if isinstance(node, ast.BinOp):
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if isinstance(node, ast.BoolOp):
            return any(self.is_tainted(v) for v in node.values)
        if isinstance(node, ast.IfExp):
            return self.is_tainted(node.body) or self.is_tainted(node.orelse)
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            return any(self.is_tainted(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.is_tainted(v) for v in node.values)
        if isinstance(node, ast.Call):
            return self._call_is_tainted(node)
        return False

    def _call_is_tainted(self, call: ast.Call) -> bool:
        func = call.func
        if isinstance(func, ast.Attribute):
            if _is_request_source(func):
                return True
            if func.attr in _PASSTHROUGH_METHODS:
                receiver_tainted = self.is_tainted(func.value)
                if func.attr == "format":
                    args = [*call.args, *(k.value for k in call.keywords)]
                    return receiver_tainted or any(self.is_tainted(a) for a in args)
                return receiver_tainted
        if isinstance(func, ast.Name) and func.id == "str" and call.args:
            return self.is_tainted(call.args[0])
        return False


def _is_request_source(node: ast.Attribute) -> bool:
    """``request.<attr>`` where attr is a known input container (Flask/Django/Starlette)."""
    return (
        isinstance(node.value, ast.Name)
        and node.value.id == "request"
        and node.attr in _REQUEST_ATTRS
    )


def _target_names(target: ast.AST) -> Iterator[str]:
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, ast.Tuple | ast.List):
        for element in target.elts:
            yield from _target_names(element)
    elif isinstance(target, ast.Starred):
        yield from _target_names(target.value)
