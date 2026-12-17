"""ADG003: imports that no declared dependency, the stdlib or the repo itself provides."""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, dotted_name, is_type_checking_block

_IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})


class HallucinatedImport:
    id: ClassVar[str] = "ADG003"
    name: ClassVar[str] = "hallucinated-import"
    severity: ClassVar[Severity] = Severity.HIGH
    description: ClassVar[str] = (
        "Import of a module that is not stdlib, not first-party and not provided by a declared "
        "dependency (pyproject.toml / requirements*.txt)."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        if not ctx.project.has_manifest:
            return
        for node in ast.walk(ctx.module):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            else:
                continue
            missing = [m for m in modules if not _is_provided(ctx, m.split(".", 1)[0])]
            if missing and not _is_optional(ctx, node):
                yield RuleHit(
                    node,
                    f"'{missing[0]}' is not stdlib, first-party or provided by a declared "
                    "dependency; it may not exist",
                )


def _is_provided(ctx: RuleContext, top_level: str) -> bool:
    return top_level in sys.stdlib_module_names or ctx.project.provides(top_level)


def _is_optional(ctx: RuleContext, node: ast.AST) -> bool:
    for ancestor in ctx.ancestors(node):
        if is_type_checking_block(ancestor):
            return True
        if isinstance(ancestor, ast.Try) and any(
            _catches_import_error(h) for h in ancestor.handlers
        ):
            return True
    return False


def _catches_import_error(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(dotted_name(t) in _IMPORT_ERRORS for t in types)
