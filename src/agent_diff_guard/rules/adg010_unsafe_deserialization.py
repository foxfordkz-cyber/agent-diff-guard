"""ADG010: code execution through eval/exec or unsafe deserializers."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, dotted_name

_ALWAYS_UNSAFE = frozenset(
    {
        f"{module}.{func}"
        for module in ("pickle", "_pickle", "cPickle", "dill", "marshal")
        for func in ("load", "loads")
    }
    | {
        "pickle.Unpickler",
        "shelve.open",
        "jsonpickle.decode",
        "yaml.unsafe_load",
        "yaml.unsafe_load_all",
    }
)
_YAML_LOAD = frozenset({"yaml.load", "yaml.load_all"})
_SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader"})


class UnsafeDeserialization:
    id: ClassVar[str] = "ADG010"
    name: ClassVar[str] = "unsafe-deserialization"
    severity: ClassVar[Severity] = Severity.CRITICAL
    description: ClassVar[str] = "eval/exec on dynamic input or a deserializer that runs code."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for call in ctx.calls:
            name = ctx.call_name(call) or ""
            message = _message(ctx, call, name)
            if message:
                yield RuleHit(call, message)


def _message(ctx: RuleContext, call: ast.Call, name: str) -> str | None:
    if name in {"eval", "exec"} and name not in ctx.import_aliases:
        if call.args and not isinstance(call.args[0], ast.Constant):
            return f"{name}() on a dynamic value executes arbitrary code"
        return None
    if name in _ALWAYS_UNSAFE:
        return f"{name}() can execute arbitrary code from untrusted data"
    if name in _YAML_LOAD and not _has_safe_loader(call):
        return f"{name}() without SafeLoader can construct arbitrary objects; use yaml.safe_load"
    if name == "torch.load" and not _keyword_is_true(call, "weights_only"):
        return "torch.load() unpickles arbitrary objects; pass weights_only=True"
    return None


def _has_safe_loader(call: ast.Call) -> bool:
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
    if loader is None and len(call.args) > 1:
        loader = call.args[1]
    name = dotted_name(loader) if loader is not None else None
    return name is not None and name.rsplit(".", 1)[-1] in _SAFE_LOADERS


def _keyword_is_true(call: ast.Call, name: str) -> bool:
    value = next((k.value for k in call.keywords if k.arg == name), None)
    return isinstance(value, ast.Constant) and value.value is True
