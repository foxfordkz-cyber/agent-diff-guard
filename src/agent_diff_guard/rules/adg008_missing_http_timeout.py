"""ADG008: outbound HTTP calls that can hang forever."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit

_REQUESTS_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
_HTTPX_CALLABLES = frozenset(
    {"httpx.Client", "httpx.AsyncClient"}
    | {
        f"httpx.{m}"
        for m in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream")
    }
)
_SESSIONS = frozenset({"requests.Session", "requests.session"})


class MissingHttpTimeout:
    id: ClassVar[str] = "ADG008"
    name: ClassVar[str] = "missing-http-timeout"
    severity: ClassVar[Severity] = Severity.MEDIUM
    description: ClassVar[str] = (
        "HTTP call without a timeout (requests/urllib) or with timeout=None."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for call in ctx.calls:
            if any(k.arg is None for k in call.keywords):
                continue
            name = ctx.call_name(call) or ""
            timeout = next((k.value for k in call.keywords if k.arg == "timeout"), None)
            if _is_requests_call(ctx, call, name) and timeout is None:
                yield RuleHit(
                    call, f"{name}() has no timeout and can hang indefinitely; pass timeout="
                )
            elif name in _HTTPX_CALLABLES and _is_none(timeout):
                yield RuleHit(call, f"{name}(timeout=None) disables httpx's default timeout")
            elif name == "urllib.request.urlopen" and timeout is None and len(call.args) < 3:
                yield RuleHit(
                    call, "urlopen() has no timeout and can hang indefinitely; pass timeout="
                )


def _is_requests_call(ctx: RuleContext, call: ast.Call, name: str) -> bool:
    module, _, method = name.rpartition(".")
    if module == "requests" and method in _REQUESTS_METHODS:
        return True
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr in _REQUESTS_METHODS
        and ctx.bound_constructor(call.func.value) in _SESSIONS
    )


def _is_none(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is None
