"""ADG005: request-controlled scheme/host reaching an outbound HTTP call."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit

_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
_CLIENTS = frozenset(
    {
        "httpx.Client",
        "httpx.AsyncClient",
        "requests.Session",
        "requests.session",
        "aiohttp.ClientSession",
    }
)
_URL_FUNCTIONS = frozenset({"urllib.request.urlopen", "urllib.request.Request"})
_FIXED_HOST = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#\s]+[/?#]")


class Ssrf:
    id: ClassVar[str] = "ADG005"
    name: ClassVar[str] = "ssrf"
    severity: ClassVar[Severity] = Severity.HIGH
    description: ClassVar[str] = (
        "Request input controls the scheme or host of an outbound HTTP request."
    )

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for call in ctx.calls:
            url = _url_argument(ctx, call)
            func = ctx.enclosing_function(call)
            if url is None or func is None:
                continue
            taint = ctx.taint(func)
            if not taint.is_tainted(url):
                continue
            resolved = url
            if isinstance(url, ast.Name):
                resolved = ctx.last_assignment(url.id, call) or url
            if _has_fixed_host(ctx, resolved):
                continue
            yield RuleHit(
                call,
                "request input controls the URL host of an outbound request; "
                "validate it against an allowlist",
            )


def _url_argument(ctx: RuleContext, call: ast.Call) -> ast.expr | None:
    if not _is_http_sink(ctx, call):
        return None
    for keyword in call.keywords:
        if keyword.arg == "url":
            return keyword.value
    method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    index = 1 if method == "request" else 0
    return call.args[index] if len(call.args) > index else None


def _is_http_sink(ctx: RuleContext, call: ast.Call) -> bool:
    name = ctx.call_name(call) or ""
    if name in _URL_FUNCTIONS:
        return True
    module, _, method = name.rpartition(".")
    if module in {"requests", "httpx"} and method in _HTTP_METHODS:
        return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in _HTTP_METHODS:
        return ctx.bound_constructor(call.func.value) in _CLIENTS
    return False


def _has_fixed_host(ctx: RuleContext, node: ast.expr) -> bool:
    """True if the constant prefix of ``node`` already pins ``scheme://host/``."""
    prefix: list[str] = []
    for part in _parts(node):
        text = _constant_text(ctx, part)
        if text is None:
            break
        prefix.append(text)
    return bool(_FIXED_HOST.match("".join(prefix)))


def _parts(node: ast.expr) -> list[ast.expr]:
    if isinstance(node, ast.JoinedStr):
        return [v.value if isinstance(v, ast.FormattedValue) else v for v in node.values]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [*_parts(node.left), *_parts(node.right)]
    return [node]


def _constant_text(ctx: RuleContext, node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return ctx.module_constants.get(node.id)
    return None
