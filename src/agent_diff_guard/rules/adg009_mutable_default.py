"""ADG009: mutable objects used as parameter defaults."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit

_MUTABLE_CALLS = frozenset(
    {
        "list",
        "dict",
        "set",
        "bytearray",
        "collections.defaultdict",
        "collections.OrderedDict",
        "collections.deque",
    }
)
_MUTABLE_DISPLAYS = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)


class MutableDefault:
    id: ClassVar[str] = "ADG009"
    name: ClassVar[str] = "mutable-default"
    severity: ClassVar[Severity] = Severity.LOW
    description: ClassVar[str] = "Mutable parameter default shared across calls."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for node in ast.walk(ctx.module):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                continue
            args = node.args
            for default in [*args.defaults, *(d for d in args.kw_defaults if d is not None)]:
                if _is_mutable(ctx, default):
                    yield RuleHit(
                        default,
                        "mutable default is created once and shared between calls; "
                        "default to None and build it inside the function",
                    )


def _is_mutable(ctx: RuleContext, node: ast.expr) -> bool:
    if isinstance(node, _MUTABLE_DISPLAYS):
        return True
    if not isinstance(node, ast.Call):
        return False
    name = ctx.call_name(node)
    if name in {"list", "dict", "set", "bytearray"} and name in ctx.import_aliases:
        return False  # shadowed builtin
    return name in _MUTABLE_CALLS
