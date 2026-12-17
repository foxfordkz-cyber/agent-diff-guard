"""ADG002: blocking I/O called directly inside ``async def``."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, iter_function_body

_BLOCKING_EXACT = frozenset(
    {
        "time.sleep",
        "urllib.request.urlopen",
        "os.system",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "httpx.Client",
        "open",
    }
)
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})
_HTTPX_FUNCTIONS = _HTTP_METHODS | {"stream"}
_SYNC_CLIENTS = frozenset({"requests.Session", "requests.session", "httpx.Client"})
_PATH_IO = frozenset({"read_text", "read_bytes", "write_text", "write_bytes"})


class BlockingIoInAsync:
    id: ClassVar[str] = "ADG002"
    name: ClassVar[str] = "blocking-io-in-async"
    severity: ClassVar[Severity] = Severity.MEDIUM
    description: ClassVar[str] = "Blocking I/O inside async def stalls the event loop."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for func in ctx.functions:
            if not isinstance(func, ast.AsyncFunctionDef):
                continue
            body = list(iter_function_body(func))
            awaited = {id(n.value) for n in body if isinstance(n, ast.Await)}
            for node in body:
                if isinstance(node, ast.Call) and id(node) not in awaited:
                    blocking = _blocking_name(ctx, node)
                    if blocking:
                        yield RuleHit(
                            node,
                            f"{blocking}() blocks the event loop inside async def {func.name}; "
                            "use an async client or asyncio.to_thread",
                        )


def _blocking_name(ctx: RuleContext, call: ast.Call) -> str | None:
    name = ctx.call_name(call)
    if name is None:
        return None
    if name == "open" and "open" in ctx.import_aliases:
        return None
    if name in _BLOCKING_EXACT:
        return name
    module, _, func = name.rpartition(".")
    if module == "requests" and func in _HTTP_METHODS:
        return name
    if module == "httpx" and func in _HTTPX_FUNCTIONS:
        return name
    if isinstance(call.func, ast.Attribute):
        if call.func.attr in _PATH_IO:
            return name
        bound = ctx.bound_constructor(call.func.value)
        if bound in _SYNC_CLIENTS and call.func.attr in _HTTPX_FUNCTIONS:
            return name
    return None
