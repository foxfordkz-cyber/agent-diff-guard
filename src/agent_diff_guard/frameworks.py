"""Which functions in a module handle a web request (FastAPI, Flask, Django).

Everything is read from the module's own syntax: a route decorator, a ``Depends(...)`` reference,
or a Django view (first parameter annotated ``HttpRequest``, or named ``request`` in ``views.py`` or
a ``views/`` package, Django's own layout). A view registered from another module
(``app.add_url_rule``, ``urlpatterns``) is not recognised.
"""

from __future__ import annotations

import ast
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent_diff_guard.detectors import Module

Function = ast.FunctionDef | ast.AsyncFunctionDef

ROUTE_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket", "route"}
APP_CONSTRUCTORS = {"fastapi.FastAPI", "fastapi.APIRouter", "flask.Flask", "flask.Blueprint"}
DEPENDENCY_MARKERS = {"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security"}
DJANGO_REQUEST = {"django.http.HttpRequest", "django.http.request.HttpRequest"}


def module_bindings(m: Module) -> dict[str, str]:
    """Module-level `name = ctor(...)`, bound once, -> the constructor's qualified name."""
    out: dict[str, str] = {}
    rebound: set[str] = set()
    for stmt in m.tree.body:
        if isinstance(stmt, ast.Assign | ast.AnnAssign) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for t in targets:
                if not isinstance(t, ast.Name):
                    continue
                if t.id in out:
                    rebound.add(t.id)
                if isinstance(stmt.value, ast.Call) and (q := m.qualname(stmt.value.func)):
                    out[t.id] = q
    return {k: v for k, v in out.items() if k not in rebound}


def _is_route(dec: ast.expr, apps: dict[str, str]) -> bool:
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ROUTE_VERBS):
        return False
    receiver = dec.func.value
    if isinstance(receiver, ast.Name) and apps.get(receiver.id) in APP_CONSTRUCTORS:
        return True
    path = dec.args[0] if dec.args else None
    return isinstance(path, ast.Constant) and isinstance(path.value, str) and path.value.startswith("/")


def _dependencies(m: Module) -> set[str]:
    """Names passed to `Depends(name)` / `Security(name)` anywhere in the module."""
    names = set()
    for node in ast.walk(m.tree):
        if isinstance(node, ast.Call) and m.qualname(node.func) in DEPENDENCY_MARKERS:
            target = (
                node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "dependency"), None)
            )
            if isinstance(target, ast.Name):
                names.add(target.id)
    return names


def _is_django_view(m: Module, fn: Function) -> bool:
    params = [*fn.args.posonlyargs, *fn.args.args]
    if not params:
        return False
    first = params[0]
    if first.annotation is not None and m.qualname(first.annotation) in DJANGO_REQUEST:
        return True
    path = PurePosixPath(m.path)
    return first.arg == "request" and (path.name == "views.py" or "views" in path.parent.parts)


def request_handlers(m: Module) -> list[Function]:
    """Route functions, FastAPI dependencies and module-level Django views."""
    apps = module_bindings(m)
    deps = _dependencies(m)
    module_level = {id(s) for s in m.tree.body}
    found = []
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if (
            any(_is_route(d, apps) for d in fn.decorator_list)
            or (fn.name in deps and id(fn) in module_level)
            or (id(fn) in module_level and _is_django_view(m, fn))
        ):
            found.append(fn)
    return found
