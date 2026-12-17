"""The rules. Each detector is a pure function of one parsed module and yields Hits;
the engine decides whether a hit touches an added line and turns it into a Finding.

Detectors only use facts visible in the module's syntax tree: import aliases, literals, module
constants and assignments in the same function. They never guess from variable names, except
ADG006, whose name patterns are part of its definition.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import pairwise
from typing import TypeGuard

from agent_diff_guard.frameworks import Function, module_bindings, request_handlers
from agent_diff_guard.models import RuleId, Severity
from agent_diff_guard.project import ProjectContext
from agent_diff_guard.taint import Taint

Located = ast.expr | ast.stmt | ast.ExceptHandler  # nodes that carry line and column info


@dataclass(frozen=True)
class Hit:
    rule_id: RuleId
    node: Located  # scope node: the finding is reported only if its lines touch the diff
    severity: Severity
    confidence: float
    message: str
    redact: str | None = None  # literal value to hide from snippets (ADG006)


@dataclass(frozen=True)
class Module:
    path: str
    tree: ast.Module
    aliases: dict[str, str]  # local name -> qualified name, from every import in the file
    constants: frozenset[str]  # module-level UPPER_CASE names bound once to a str literal
    project: ProjectContext
    siblings: frozenset[str]  # modules importable by bare name from this file's directory
    base: ast.Module | None = None  # the file before the change, when the diff has one (ADG008)

    @classmethod
    def build(
        cls,
        path: str,
        tree: ast.Module,
        project: ProjectContext,
        siblings: frozenset[str],
        base: ast.Module | None = None,
    ) -> Module:
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        aliases[a.asname] = a.name
                    else:
                        top = a.name.split(".")[0]
                        aliases[top] = top
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for a in node.names:
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        bound = Counter(
            t.id for stmt in tree.body if isinstance(stmt, ast.Assign) for t in stmt.targets if isinstance(t, ast.Name)
        )
        constants = frozenset(
            t.id
            for stmt in tree.body
            if isinstance(stmt, ast.Assign) and _is_str(stmt.value)
            for t in stmt.targets
            if isinstance(t, ast.Name) and t.id.isupper() and bound[t.id] == 1
        )
        return cls(path, tree, aliases, constants, project, siblings, base)

    def qualname(self, expr: ast.expr) -> str | None:
        """`rq.get` -> 'requests.get' given `import requests as rq`. Unimported names stay as-is."""
        if isinstance(expr, ast.Name):
            return self.aliases.get(expr.id, expr.id)
        if isinstance(expr, ast.Attribute) and (base := self.qualname(expr.value)):
            return f"{base}.{expr.attr}"
        return None


def _is_str(expr: ast.AST | None) -> TypeGuard[ast.Constant]:
    return isinstance(expr, ast.Constant) and isinstance(expr.value, str)


def _str_value(expr: ast.AST | None) -> str | None:
    return expr.value if isinstance(expr, ast.Constant) and isinstance(expr.value, str) else None


def _kwarg(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


# --------------------------------------------------------------------------- ADG001

BROAD = {"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"}


def _broad_names(m: Module, expr: ast.expr | None) -> set[str]:
    if expr is None:
        return {"bare"}
    items = expr.elts if isinstance(expr, ast.Tuple) else [expr]
    return {q.removeprefix("builtins.") for e in items if (q := m.qualname(e)) in BROAD}


def _is_silent(body: list[ast.stmt]) -> bool:
    return all(
        isinstance(s, ast.Pass | ast.Continue | ast.Break)
        or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))  # docstring or `...`
        for s in body
    )


def silent_exception(m: Module) -> Iterator[Hit]:
    for node in ast.walk(m.tree):
        if isinstance(node, ast.ExceptHandler) and _is_silent(node.body):
            broad = _broad_names(m, node.type)
            if broad:
                yield _swallow_hit(node, broad, "except " + (ast.unparse(node.type) if node.type else ""))
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                call = item.context_expr
                if isinstance(call, ast.Call) and m.qualname(call.func) == "contextlib.suppress":
                    broad = set().union(*(_broad_names(m, a) for a in call.args)) if call.args else set()
                    if broad:
                        yield _swallow_hit(call, broad, ast.unparse(call))


def _swallow_hit(node: Located, broad: set[str], what: str) -> Hit:
    # bare `except:` and BaseException also swallow KeyboardInterrupt and asyncio.CancelledError
    severe = bool(broad & {"bare", "BaseException"})
    return Hit(
        RuleId.SILENT_EXCEPTION,
        node,
        Severity.HIGH if severe else Severity.MEDIUM,
        0.95,
        f"`{what.strip()}` swallows every error silently: log it, re-raise, or catch a narrower type.",
    )


# --------------------------------------------------------------------------- ADG002

NETWORK_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
BLOCKING: dict[str, Severity] = {
    **{f"requests.{v}": Severity.HIGH for v in NETWORK_VERBS},
    **{f"httpx.{v}": Severity.HIGH for v in NETWORK_VERBS | {"stream"}},
    "urllib.request.urlopen": Severity.HIGH,
    "socket.create_connection": Severity.HIGH,
    **{f"subprocess.{f}": Severity.HIGH for f in ("run", "call", "check_call", "check_output")},
    "os.system": Severity.HIGH,
    "os.popen": Severity.HIGH,
    "time.sleep": Severity.HIGH,
    "open": Severity.MEDIUM,
    "builtins.open": Severity.MEDIUM,
}
PATH_IO = {"read_text", "read_bytes", "write_text", "write_bytes", "open"}


def _nodes(roots: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """`roots` and every node under them, without entering nested def/lambda/class bodies."""
    stack: list[ast.AST] = list(roots)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
            stack.extend(ast.iter_child_nodes(node))


def blocking_io_in_async(m: Module) -> Iterator[Hit]:
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.AsyncFunctionDef):
            continue
        body = list(_nodes(fn.body))
        awaited = {id(n.value) for n in body if isinstance(n, ast.Await)}
        for call in body:
            if not isinstance(call, ast.Call) or id(call) in awaited:
                continue
            name = m.qualname(call.func)
            severity = BLOCKING.get(name or "")
            if severity is None and isinstance(call.func, ast.Attribute) and call.func.attr in PATH_IO:
                receiver = call.func.value
                if isinstance(receiver, ast.Call) and m.qualname(receiver.func) == "pathlib.Path":
                    name, severity = f"Path.{call.func.attr}", Severity.MEDIUM
            if severity is None:
                continue
            if name == "time.sleep" and call.args and _is_zero(call.args[0]):
                severity = Severity.LOW
            yield Hit(
                RuleId.BLOCKING_IO_IN_ASYNC,
                call,
                severity,
                0.95,
                f"`{name}` blocks the event loop inside `async def {fn.name}`: use an async client "
                "or `await asyncio.to_thread(...)`.",
            )


def _is_zero(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Constant) and expr.value == 0


# --------------------------------------------------------------------------- ADG003


def _guarded_imports(tree: ast.Module) -> Iterator[ast.Import | ast.ImportFrom]:
    """Absolute imports, minus those under `if TYPE_CHECKING:` or in a `try` that handles
    ImportError (optional dependencies)."""

    def visit(nodes: list[ast.stmt]) -> Iterator[ast.Import | ast.ImportFrom]:
        for node in nodes:
            if isinstance(node, ast.Import) or (isinstance(node, ast.ImportFrom) and node.level == 0):
                yield node
            elif isinstance(node, ast.If):
                test = ast.unparse(node.test)
                if test not in ("TYPE_CHECKING", "typing.TYPE_CHECKING"):
                    yield from visit(node.body)
                yield from visit(node.orelse)
            elif isinstance(node, ast.Try | ast.TryStar):
                caught = {ast.unparse(h.type) for h in node.handlers if h.type is not None}
                optional = any(name in text for text in caught for name in ("ImportError", "ModuleNotFoundError"))
                if not optional:
                    yield from visit(node.body)
                for h in node.handlers:
                    yield from visit(h.body)
                yield from visit(node.orelse + node.finalbody)
            elif isinstance(node, ast.For | ast.AsyncFor | ast.While):
                yield from visit(node.body + node.orelse)
            elif isinstance(node, ast.With | ast.AsyncWith | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                yield from visit(node.body)

    return visit(tree.body)


def unresolvable_import(m: Module) -> Iterator[Hit]:
    if not m.project.has_manifest:  # no manifest: every third-party import would be a false alarm
        return
    for node in _guarded_imports(m.tree):
        modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
        for module in modules:
            top = module.split(".")[0]
            if top and top != "__future__" and top not in m.siblings and not m.project.resolves(top):
                yield Hit(
                    RuleId.UNRESOLVABLE_IMPORT,
                    node,
                    Severity.HIGH,
                    0.97,
                    f"`{top}` is not in the standard library, not a first-party package and not "
                    "provided by any dependency declared in pyproject.toml or requirements*.txt "
                    "(possibly a hallucinated package).",
                )


# --------------------------------------------------------------------------- ADG004

SQL_METHODS = {"execute", "executemany", "executescript", "exec_driver_sql", "raw"}
SQL_FUNCTIONS = {
    "sqlalchemy.text",
    "sqlalchemy.sql.text",
    "sqlalchemy.sql.expression.text",
    "pandas.read_sql",
    "pandas.read_sql_query",
}


def _is_constant(m: Module, expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.Name):
        return expr.id in m.constants
    if isinstance(expr, ast.JoinedStr):
        return all(_is_constant(m, v.value if isinstance(v, ast.FormattedValue) else v) for v in expr.values)
    if isinstance(expr, ast.BinOp):
        return _is_constant(m, expr.left) and _is_constant(m, expr.right)
    return False


def _stringish(expr: ast.expr) -> bool:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _stringish(expr.left) or _stringish(expr.right)
    return _is_str(expr) or isinstance(expr, ast.JoinedStr)


def _interpolated(m: Module, expr: ast.expr) -> list[ast.expr]:
    """Non-constant values that `expr` splices into a string; empty if it builds none."""
    if isinstance(expr, ast.JoinedStr):
        return [v.value for v in expr.values if isinstance(v, ast.FormattedValue) and not _is_constant(m, v.value)]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod) and _stringish(expr.left):
        right = expr.right.elts if isinstance(expr.right, ast.Tuple) else [expr.right]
        return [e for e in right if not _is_constant(m, e)]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add) and _stringish(expr):
        parts: list[ast.expr] = []
        for side in (expr.left, expr.right):
            parts += _interpolated(m, side) if _stringish(side) else ([] if _is_constant(m, side) else [side])
        return parts
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
        and _is_str(expr.func.value)
    ):
        args = [*expr.args, *(k.value for k in expr.keywords)]
        return [a for a in args if not _is_constant(m, a)]
    return []


def _last_assignment(fn: ast.AST, name: str, before: int) -> ast.expr | None:
    """Value of the textually last `name = ...` in `fn` above line `before` (no branch analysis)."""
    best: ast.Assign | None = None
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Assign)
            and node.lineno < before
            and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
            and (best is None or node.lineno > best.lineno)
        ):
            best = node
    return best.value if best else None


def sql_injection(m: Module) -> Iterator[Hit]:
    scopes: list[ast.AST] = [
        m.tree,
        *(n for n in ast.walk(m.tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)),
    ]
    seen: set[int] = set()
    for scope in reversed(scopes):  # innermost function first, so a local assignment wins
        for call in ast.walk(scope):
            if id(call) in seen or not isinstance(call, ast.Call) or not call.args:
                continue
            seen.add(id(call))
            sink = isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS
            if not (sink or m.qualname(call.func) in SQL_FUNCTIONS):
                continue
            query = call.args[0]
            if isinstance(query, ast.Name) and scope is not m.tree:
                query = _last_assignment(scope, query.id, call.lineno) or query
            values = _interpolated(m, query)
            if values:
                shown = ", ".join(f"`{ast.unparse(v)}`" for v in values[:3])
                yield Hit(
                    RuleId.SQL_INJECTION,
                    call,
                    Severity.HIGH,
                    0.6,
                    f"SQL built from non-constant {shown}: pass values as bound parameters "
                    "(origin not traced in this version).",
                )


# --------------------------------------------------------------------------- ADG005

URL_FUNCTIONS = {"urllib.request.urlopen", "urllib.request.Request"}
URL_VERBS = NETWORK_VERBS | {"stream", "ws_connect", "urlopen"}
METHOD_FIRST = {"request", "stream", "urlopen"}  # `client.request("GET", url)`
AUTHORITY = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#@\s]+[/?#]")
HOST_PARSERS = {"urllib.parse.urlsplit", "urllib.parse.urlparse", "httpx.URL"}
HOST_ATTRS = {"hostname", "host", "netloc"}
COLLECTIONS = {"set", "frozenset", "tuple", "list", "builtins.set", "builtins.frozenset"}


def _url_arg(name: str, call: ast.Call) -> ast.expr | None:
    owner, _, verb = name.rpartition(".")
    if name in URL_FUNCTIONS:
        index = 0
    elif (
        owner
        in {"requests", "httpx"}
        | REQUESTS_SESSIONS
        | HTTPX_CLIENTS
        | {
            "aiohttp.ClientSession",
            "urllib3.PoolManager",
        }
        and verb in URL_VERBS
    ):
        index = 1 if verb in METHOD_FIRST else 0
    else:
        return None
    url = _kwarg(call, "url")
    return url if url is not None else (call.args[index] if len(call.args) > index else None)


def _module_str(m: Module, name: str) -> str | None:
    if name not in m.constants:
        return None
    for stmt in m.tree.body:
        if isinstance(stmt, ast.Assign) and any(_is_name(t, name) for t in stmt.targets):
            return _str_value(stmt.value)
    return None


def _constant_prefix(m: Module, expr: ast.expr) -> str:
    """The literal text a URL starts with, through f-strings, `+` and module string constants."""
    parts: list[ast.expr] = []

    def flatten(e: ast.expr) -> None:
        if isinstance(e, ast.JoinedStr):
            parts.extend(v.value if isinstance(v, ast.FormattedValue) else v for v in e.values)
        elif isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            flatten(e.left)
            flatten(e.right)
        else:
            parts.append(e)

    flatten(expr)
    prefix = ""
    for part in parts:
        text = _str_value(part) if _is_str(part) else _module_str(m, part.id) if isinstance(part, ast.Name) else None
        if text is None:
            break
        prefix += text
    return prefix


def _base_url_clients(m: Module, fn: Function) -> set[str]:
    """Names bound to a client constructed with a constant `base_url=`."""
    out = set()
    for node in [*m.tree.body, *_nodes(fn.body)]:
        pairs: list[tuple[ast.expr, ast.expr]] = []
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            pairs = [(node.targets[0], node.value)]
        elif isinstance(node, ast.With | ast.AsyncWith):
            pairs = [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars is not None]
        for target, value in pairs:
            base = _kwarg(value, "base_url") if isinstance(value, ast.Call) else None
            if isinstance(target, ast.Name) and base is not None and _constant_prefix(m, base):
                out.add(target.id)
    return out


def _host_pinned(m: Module, fn: Function, call: ast.Call, url: ast.expr) -> bool:
    prefix = _constant_prefix(m, url)
    if AUTHORITY.match(prefix):
        return True
    root = _chain(call.func)[0]
    return prefix.startswith("/") and isinstance(root, ast.Name) and root.id in _base_url_clients(m, fn)


def _host_of(m: Module, expr: ast.expr, hosts: dict[str, str]) -> str | None:
    """`urlsplit(u).hostname` -> 'u', also through a name bound to it."""
    if isinstance(expr, ast.Name):
        return hosts.get(expr.id)
    if (
        isinstance(expr, ast.Attribute)
        and expr.attr in HOST_ATTRS
        and isinstance(expr.value, ast.Call)
        and m.qualname(expr.value.func) in HOST_PARSERS
        and expr.value.args
        and isinstance(expr.value.args[0], ast.Name)
    ):
        return expr.value.args[0].id
    return None


def _allowlists(m: Module) -> set[str]:
    """Module-level names bound to a literal collection: the allowed hosts."""
    out = set()
    for stmt in m.tree.body:
        value = stmt.value if isinstance(stmt, ast.Assign | ast.AnnAssign) else None
        literal = isinstance(value, ast.Set | ast.List | ast.Tuple) or (
            isinstance(value, ast.Call) and m.qualname(value.func) in COLLECTIONS
        )
        targets = (
            stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target] if isinstance(stmt, ast.AnnAssign) else []
        )
        out |= {t.id for t in targets if isinstance(t, ast.Name) and literal}
    return out


def _host_checked(m: Module, fn: Function, sink: ast.Call) -> set[str]:
    """URL names whose host is compared with an allowlist on every path to `sink`."""
    body = list(_nodes(fn.body))
    hosts = {
        n.targets[0].id: url
        for n in body
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and (url := _host_of(m, n.value, {}))
    }
    allowed = _allowlists(m)
    out = set()
    for stmt in (n for n in body if isinstance(n, ast.If)):
        test, negated = stmt.test, False
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            test, negated = test.operand, True
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In | ast.NotIn)):
            continue
        listed = test.comparators[0]
        url = _host_of(m, test.left, hosts)
        if url is None or not (isinstance(listed, ast.Name) and listed.id in allowed):
            continue
        negated ^= isinstance(test.ops[0], ast.NotIn)
        inside = stmt.body[0].lineno <= sink.lineno <= (stmt.body[-1].end_lineno or 0)
        exits = any(stmt is s for s in fn.body) and stmt.lineno < sink.lineno and _leaves(stmt.body)
        if (inside and not negated) or (exits and negated):
            out.add(url)
    return out


def _is_true(expr: ast.expr | None) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is True


def _leaves(stmts: list[ast.stmt]) -> bool:
    return any(isinstance(n, ast.Raise | ast.Return) for n in _nodes(stmts))


def _returned(fn: Function, call: ast.Call) -> bool:
    """The call's result, or a name bound to it, reaches a `return`."""
    holders = {
        t.id
        for n in _nodes(fn.body)
        if isinstance(n, ast.Assign) and any(c is call for c in ast.walk(n.value))
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    for ret in (n.value for n in _nodes(fn.body) if isinstance(n, ast.Return) and n.value is not None):
        if any(c is call for c in ast.walk(ret)) or _names(ret) & holders:
            return True
    return False


def ssrf_unvalidated_url(m: Module) -> Iterator[Hit]:
    handlers = {id(f) for f in request_handlers(m)}
    for fn in ast.walk(m.tree):
        if not isinstance(fn, Function):
            continue
        body = list(_nodes(fn.body))
        clients = _clients(m, fn)
        taint: Taint | None = None
        for call in (n for n in body if isinstance(n, ast.Call)):
            name = _callee(m, call, clients)
            url = _url_arg(name, call) if name else None
            if url is None:
                continue
            taint = taint or Taint(m, fn, id(fn) in handlers, body)
            if not taint.tainted(url) or _host_pinned(m, fn, call, url):
                continue
            if isinstance(url, ast.Name) and url.id in _host_checked(m, fn, call):
                continue
            notes = []
            if any(_is_true(_kwarg(call, k)) for k in ("follow_redirects", "allow_redirects")):
                notes.append(" Redirects are enabled, so even an allowed host can forward the request elsewhere.")
            if _returned(fn, call):
                notes.append(" The response goes back to the caller (full-read SSRF).")
            yield Hit(
                RuleId.SSRF,
                call,
                Severity.HIGH,
                0.75,
                f"`{name}` fetches `{ast.unparse(url)[:60]}`, which comes from the request, without checking "
                "the host against an allowlist: a caller can point the server at internal addresses." + "".join(notes),
            )


# --------------------------------------------------------------------------- ADG006

SECRET_NAME = re.compile(r"(?i)(secret|token|api[_-]?key|passw(or)?d|private[_-]?key|access[_-]?key|client[_-]?secret)")
NOT_SECRET_NAME = re.compile(
    r"(?i)(_url|_path|_file|_name|_header|_field)$|sha\d*|md5|digest|checksum|hash|etag|fingerprint"
)
PLACEHOLDER = re.compile(r"(?i)example|changeme|dummy|placeholder|your|xxx|[<{$]")
VENDOR = re.compile(
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|xox[bpa]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def _secret_value(name: str, value: str) -> bool:
    return (
        bool(SECRET_NAME.search(name))
        and not NOT_SECRET_NAME.search(name)
        and len(value) >= 16
        and entropy(value) >= 3.5
        and not PLACEHOLDER.search(value)
        and "://" not in value
        and not value.startswith(("/", "./", "../", "~/"))
    )


def _named_literals(m: Module) -> Iterator[tuple[str, ast.Constant]]:
    """(name, literal) pairs: assignments, keyword arguments, dict items and env-lookup defaults."""
    for node in ast.walk(m.tree):
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None and _is_str(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    yield t.id, node.value
                elif isinstance(t, ast.Attribute):
                    yield t.attr, node.value
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg and isinstance(k.value, ast.Constant):
                    yield k.arg, k.value
            if m.qualname(node.func) in ("os.getenv", "os.environ.get") and len(node.args) == 2:
                name, default = node.args
                if (env_name := _str_value(name)) is not None and isinstance(default, ast.Constant):
                    yield env_name, default
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if (key_name := _str_value(key)) is not None and isinstance(value, ast.Constant):
                    yield key_name, value


def hardcoded_secret(m: Module) -> Iterator[Hit]:
    reported: set[int] = set()
    for name, lit in _named_literals(m):
        if isinstance(lit.value, str) and _secret_value(name, lit.value) and id(lit) not in reported:
            reported.add(id(lit))
            yield _secret_hit(lit, f"`{name}`")
    for node in ast.walk(m.tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in reported:
            if not VENDOR.search(node.value):
                continue
            reported.add(id(node))
            yield _secret_hit(node, "a string literal")


def _secret_hit(lit: ast.Constant, where: str) -> Hit:
    value = str(lit.value)
    return Hit(
        RuleId.HARDCODED_SECRET,
        lit,
        Severity.CRITICAL,
        0.9,
        f"Hard-coded credential in {where} ({value[:4]}... len={len(value)}): load it from the "
        "environment or a secret store, and rotate it.",
        redact=value,
    )


# --------------------------------------------------------------------------- ADG007

DJANGO_TERMINAL = {
    "get",
    "first",
    "last",
    "count",
    "exists",
    "aggregate",
    "update",
    "delete",
    "earliest",
    "latest",
    "in_bulk",
    "get_or_create",
    "update_or_create",
}
SA_EXECUTE = {"execute", "scalars", "scalar", "get", "query"}
SA_SESSIONS = {
    "sqlalchemy.orm.Session",
    "sqlalchemy.orm.session.Session",
    "sqlalchemy.orm.scoped_session",
    "sqlalchemy.ext.asyncio.AsyncSession",
    "sqlalchemy.ext.asyncio.async_scoped_session",
}
Loop = ast.For | ast.AsyncFor | ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp


def _chain(expr: ast.expr) -> tuple[ast.expr, list[str]]:
    """`await A.objects.filter(x).count()` -> (Name A, ["objects", "filter", "count"])."""
    attrs: list[str] = []
    while True:
        if isinstance(expr, ast.Call | ast.Await):
            expr = expr.func if isinstance(expr, ast.Call) else expr.value
        elif isinstance(expr, ast.Attribute):
            attrs.append(expr.attr)
            expr = expr.value
        else:
            return expr, attrs[::-1]


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _django_models(m: Module) -> set[str]:
    """Names imported from a `models` module (any level), and model classes defined here."""
    found = set()
    for node in ast.walk(m.tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] == "models":
            found |= {a.asname or a.name for a in node.names}
        elif isinstance(node, ast.ClassDef) and any(ast.unparse(b).endswith("models.Model") for b in node.bases):
            found.add(node.name)
    return found


def _annotated_as(m: Module, annotation: ast.expr | None, types: set[str]) -> bool:
    return annotation is not None and any(
        m.qualname(n) in types for n in ast.walk(annotation) if isinstance(n, ast.Name | ast.Attribute)
    )


def _sessions(m: Module, fn: Function) -> set[str]:
    """Names in `fn` that hold a SQLAlchemy session: by annotation, constructor or `with ... as`."""
    found = {name for name, ctor in module_bindings(m).items() if ctor in SA_SESSIONS}
    params = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    found |= {a.arg for a in params if _annotated_as(m, a.annotation, SA_SESSIONS)}
    for n in _nodes(fn.body):
        if (
            isinstance(n, ast.AnnAssign)
            and isinstance(n.target, ast.Name)
            and _annotated_as(m, n.annotation, SA_SESSIONS)
        ):
            found.add(n.target.id)
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and m.qualname(n.value.func) in SA_SESSIONS:
            found |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        elif isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
            ctx = n.context_expr
            if isinstance(ctx, ast.Call) and m.qualname(ctx.func) in SA_SESSIONS:
                found.add(n.optional_vars.id)
    return found


def _loop_parts(loop: Loop) -> tuple[list[ast.AST], list[ast.expr], set[str]]:
    """(nodes that run once per iteration, iterables, names bound by the loop itself)."""
    if isinstance(loop, ast.For | ast.AsyncFor):
        return list(_nodes(loop.body)), [loop.iter], _names(loop.target)
    first, *rest = loop.generators
    per_item: list[ast.AST] = [*first.ifs, *rest]
    per_item += [loop.key, loop.value] if isinstance(loop, ast.DictComp) else [loop.elt]
    return list(_nodes(per_item)), [first.iter], set().union(*(_names(g.target) for g in loop.generators))


def _loop_dependent(nodes: list[ast.AST], bound: set[str]) -> set[str]:
    """Loop targets plus names assigned, inside the loop, from something that depends on them."""
    dependent = set(bound)
    changed = True
    while changed:
        changed = False
        for n in nodes:
            pairs: list[tuple[ast.AST, ast.AST]] = []
            if isinstance(n, ast.Assign):
                pairs = [(t, n.value) for t in n.targets]
            elif isinstance(n, ast.AnnAssign | ast.AugAssign | ast.NamedExpr) and n.value is not None:
                pairs = [(n.target, n.value)]
            elif isinstance(n, ast.For | ast.AsyncFor | ast.comprehension):
                pairs = [(n.target, n.iter)]
            for target, value in pairs:
                new = _names(target) - dependent
                if new and _names(value) & dependent:
                    dependent |= new
                    changed = True
    return dependent


def _is_batched(call: ast.expr, dependent: set[str]) -> bool:
    """`filter(id__in=chunk)` or `.in_(chunk)`: one query per batch, not per row."""
    for n in ast.walk(call):
        if isinstance(n, ast.Call):
            if any((k.arg or "").endswith("__in") and _names(k.value) & dependent for k in n.keywords):
                return True
            if (
                isinstance(n.func, ast.Attribute)
                and n.func.attr == "in_"
                and any(_names(a) & dependent for a in n.args)
            ):
                return True
    return False


def _query_calls(nodes: list[ast.AST], models: set[str], sessions: set[str]) -> Iterator[ast.expr]:
    """Outermost calls of each method chain that runs a query: a Django terminal method on
    `Model.objects...`, a related manager `obj.<name>_set...`, or a SQLAlchemy session method."""
    receivers = set()
    for n in nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            inner = n.func.value.value if isinstance(n.func.value, ast.Await) else n.func.value
            receivers.add(id(inner))
    for n in nodes:
        if not isinstance(n, ast.Call) or id(n) in receivers:
            continue
        root, attrs = _chain(n)
        if not isinstance(root, ast.Name) or not attrs:
            continue
        django = root.id in models and attrs[0] == "objects" and attrs[-1] in DJANGO_TERMINAL
        related = len(attrs) > 1 and attrs[0].endswith("_set")
        if django or related or (root.id in sessions and attrs[0] in SA_EXECUTE):
            yield n


def _queryset_iterations(nodes: list[ast.AST], models: set[str]) -> Iterator[ast.expr]:
    """`for x in Model.objects.filter(...)` and `list(Model.objects...)`: iteration runs the query."""
    for n in nodes:
        candidates: list[ast.expr] = []
        if isinstance(n, ast.For | ast.AsyncFor | ast.comprehension):
            candidates = [n.iter]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "list" and n.args:
            candidates = [n.args[0]]
        for c in candidates:
            root, attrs = _chain(c)
            if isinstance(root, ast.Name) and root.id in models and attrs[:1] == ["objects"]:
                yield c


def _is_small_literal(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Tuple | ast.List | ast.Set) and len(expr.elts) <= 5


def _iterates_all(expr: ast.expr) -> bool:
    return _chain(expr)[1][-1:] == ["all"]


def orm_query_in_loop(m: Module) -> Iterator[Hit]:
    models = _django_models(m)
    handlers = {id(fn) for fn in request_handlers(m)}
    reported: set[int] = set()
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        sessions = _sessions(m, fn)
        for loop in _nodes(fn.body):
            if not isinstance(loop, Loop):
                continue
            nodes, iterables, bound = _loop_parts(loop)
            if any(_is_small_literal(i) for i in iterables):
                continue
            dependent = _loop_dependent(nodes, bound)
            unbounded = id(fn) in handlers and any(_iterates_all(i) for i in iterables)
            queries = [*_query_calls(nodes, models, sessions), *_queryset_iterations(nodes, models)]
            for q in queries:
                if id(q) in reported or not _names(q) & dependent or _is_batched(q, dependent):
                    continue
                reported.add(id(q))
                yield Hit(
                    RuleId.ORM_QUERY_IN_LOOP,
                    q,
                    Severity.HIGH if unbounded else Severity.MEDIUM,
                    0.85,
                    f"`{ast.unparse(q)[:80]}` runs one query per item of `{ast.unparse(iterables[0])[:60]}` (N+1): "
                    "load the rows in one query before the loop (`__in` / `.in_()`, `select_related`, "
                    "`prefetch_related`, `selectinload`).",
                )


# --------------------------------------------------------------------------- ADG008

REQUESTS_SESSIONS = {"requests.Session", "requests.session", "requests.sessions.Session"}
HTTPX_CLIENTS = {"httpx.Client", "httpx.AsyncClient"}
CLIENTS = (
    REQUESTS_SESSIONS
    | HTTPX_CLIENTS
    | {
        "aiohttp.ClientSession",
        "urllib3.PoolManager",
        "openai.OpenAI",
        "openai.AsyncOpenAI",
        "openai.AzureOpenAI",
        "anthropic.Anthropic",
        "anthropic.AsyncAnthropic",
    }
)
EXTERNAL_MODULES = (
    "requests.",
    "httpx.",
    "aiohttp.",
    "urllib.request.",
    "urllib3.",
    "socket.",
    "subprocess.",
    "psycopg.",
    "psycopg2.",
    "smtplib.",
)
SUBPROCESS_WAITS = {f"subprocess.{f}" for f in ("run", "call", "check_call", "check_output")}
PSYCOPG_CONNECT = {
    "psycopg2.connect",
    "psycopg.connect",
    "psycopg.Connection.connect",
    "psycopg.AsyncConnection.connect",
}
TENACITY = {"tenacity.retry", "tenacity.Retrying", "tenacity.AsyncRetrying", "tenacity.asyncio.AsyncRetrying"}
STOP_NEVER = {"tenacity.stop_never", "tenacity.stop.stop_never"}
BACKOFF = {"backoff.on_exception", "backoff.on_predicate"}
CLOCKS = {"time.time", "time.monotonic", "time.perf_counter", "datetime.datetime.now", "datetime.datetime.utcnow"}
BOUND_KWARGS = {"timeout", "connect_timeout", "stop", "max_tries", "max_time"}


def _is_none(expr: ast.expr | None) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is None


def _forwards_kwargs(call: ast.Call) -> bool:
    return any(k.arg is None for k in call.keywords)


def _clients(m: Module, fn: Function | None) -> dict[str, str]:
    """Names bound to an HTTP/SDK client, at module level or in `fn`: name -> constructor."""
    out = {k: v for k, v in module_bindings(m).items() if v in CLIENTS}
    for node in _nodes(fn.body) if fn else ():
        pairs: list[tuple[ast.expr, ast.expr]] = []
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            pairs = [(node.targets[0], node.value)]
        elif isinstance(node, ast.With | ast.AsyncWith):
            pairs = [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars is not None]
        for target, value in pairs:
            if isinstance(target, ast.Name):
                ctor = m.qualname(value.func) if isinstance(value, ast.Call) else None
                if ctor is not None and ctor in CLIENTS:
                    out[target.id] = ctor
                else:
                    out.pop(target.id, None)
    return out


def _callee(m: Module, call: ast.Call, clients: dict[str, str]) -> str | None:
    """`s.get` -> 'requests.Session.get' when `s` is a Session; module functions by qualified name."""
    if isinstance(call.func, ast.Attribute):
        root, attrs = _chain(call.func)
        if isinstance(root, ast.Name) and root.id in clients:
            return ".".join([clients[root.id], *attrs])
    return m.qualname(call.func)


def _unbounded_timeout(m: Module, timeout: ast.expr | None) -> bool:
    """`None`, or `httpx.Timeout(None)` with nothing else set."""
    if _is_none(timeout):
        return True
    return (
        isinstance(timeout, ast.Call)
        and m.qualname(timeout.func) == "httpx.Timeout"
        and len(timeout.args) == 1
        and _is_none(timeout.args[0])
        and not timeout.keywords
    )


def _missing_timeout(m: Module, call: ast.Call, name: str) -> str | None:
    """Why this call can wait forever, or None. Only libraries whose default is "no timeout"."""
    if _forwards_kwargs(call):
        return None  # `**kwargs` may carry the timeout
    timeout = _kwarg(call, "timeout")
    owner, _, verb = name.rpartition(".")
    if (owner == "requests" or owner in REQUESTS_SESSIONS) and verb in NETWORK_VERBS:
        if timeout is None:
            return "has no `timeout=`, and requests never times out by default"
        return "sets `timeout=None`, which turns the timeout off" if _unbounded_timeout(m, timeout) else None
    if (owner == "httpx" and verb in NETWORK_VERBS | {"stream"}) or name in HTTPX_CLIENTS or owner in HTTPX_CLIENTS:
        return "sets `timeout=None`, which turns off httpx's 5 s default" if _unbounded_timeout(m, timeout) else None
    if name == "urllib.request.urlopen":
        timeout = timeout or (call.args[2] if len(call.args) > 2 else None)
        return "has no `timeout=`, so it waits on the socket default, which is no timeout" if timeout is None else None
    if name in SUBPROCESS_WAITS:
        return "has no `timeout=`, so a child process that hangs blocks the caller forever" if timeout is None else None
    if name in PSYCOPG_CONNECT and _kwarg(call, "connect_timeout") is None:
        dsn = call.args[0] if call.args else _kwarg(call, "dsn") or _kwarg(call, "conninfo")
        if dsn is None or ((text := _str_value(dsn)) is not None and "connect_timeout" not in text):
            return "has no `connect_timeout`, so libpq waits for an unreachable server forever"
    return None


def _retry_without_stop(m: Module, node: ast.expr) -> str | None:
    call = node if isinstance(node, ast.Call) else None
    name = m.qualname(call.func if call else node)
    if name in TENACITY:
        if call is None:
            return f"`@{ast.unparse(node)}` retries forever: tenacity's default is `stop_never`"
        stop = _kwarg(call, "stop")
        if stop is None and not _forwards_kwargs(call):
            return f"`{name}` has no `stop=`, and tenacity's default is `stop_never`"
        if stop is not None and m.qualname(stop) in STOP_NEVER:
            return f"`{name}` is given `stop=stop_never`"
    if name in BACKOFF and call is not None and not _forwards_kwargs(call):
        limits = [_kwarg(call, k) for k in ("max_tries", "max_time")]
        if all(v is None or _is_none(v) for v in limits):
            return f"`{name}` has no `max_tries` or `max_time`, so it retries forever"
    return None


def _is_external(m: Module, call: ast.Call, clients: dict[str, str]) -> bool:
    name = _callee(m, call, clients) or ""
    return name.startswith(EXTERNAL_MODULES) or name.split(".")[0] in {c.split(".")[0] for c in CLIENTS}


def _swallows(handler: ast.ExceptHandler) -> bool:
    return not any(isinstance(n, ast.Raise | ast.Return | ast.Break) for n in _nodes(handler.body))


def _has_bound(m: Module, fn: Function, loop: ast.While) -> bool:
    """A counter or a clock read is compared somewhere in the loop."""
    body = list(_nodes(loop.body))
    counters = {n.target.id for n in body if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)}
    counters |= {
        t.id
        for n in body
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.BinOp)
        for t in n.targets
        if isinstance(t, ast.Name) and t.id in _names(n.value)
    }
    clocks = {
        t.id
        for n in _nodes(fn.body)
        if isinstance(n, ast.Assign)
        and any(isinstance(c, ast.Call) and m.qualname(c.func) in CLOCKS for c in ast.walk(n.value))
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    for cmp in (n for n in body if isinstance(n, ast.Compare)):
        if _names(cmp) & (counters | clocks):
            return True
        if any(isinstance(c, ast.Call) and m.qualname(c.func) in CLOCKS for c in ast.walk(cmp)):
            return True
    return False


def _endless_retries(m: Module, fn: Function, clients: dict[str, str]) -> Iterator[Hit]:
    for loop in _nodes(fn.body):
        if not (isinstance(loop, ast.While) and isinstance(loop.test, ast.Constant) and loop.test.value):
            continue
        for t in (n for n in _nodes(loop.body) if isinstance(n, ast.Try)):
            calls = [c for c in _nodes(t.body) if isinstance(c, ast.Call) and _is_external(m, c, clients)]
            if calls and any(_swallows(h) for h in t.handlers) and not _has_bound(m, fn, loop):
                name = _callee(m, calls[0], clients)
                yield Hit(
                    RuleId.UNBOUNDED_EXTERNAL_CALL,
                    loop,
                    Severity.HIGH,
                    0.9,
                    f"`while {ast.unparse(loop.test)}` retries `{name}` after every failure with no attempt "
                    "counter or deadline: a service that stays down keeps this loop spinning forever.",
                )
                break


def _scoped_calls(tree: ast.AST, scope: str = "") -> Iterator[tuple[str, ast.Call]]:
    """Every call with the dotted path of the def/class around it (decorators count as inside)."""
    for child in ast.iter_child_nodes(tree):
        inner = f"{scope}.{child.name}" if isinstance(child, Function | ast.ClassDef) else scope
        if isinstance(child, ast.Call):
            yield scope, child
        yield from _scoped_calls(child, inner)


def _bounds(m: Module, call: ast.Call) -> set[str]:
    return {
        k.arg
        for k in call.keywords
        if k.arg in BOUND_KWARGS and not _unbounded_timeout(m, k.value) and m.qualname(k.value) not in STOP_NEVER
    }


def _removed_bounds(m: Module) -> Iterator[Hit]:
    """Diff rule: a call that had an explicit timeout/stop in the base version lost it."""
    if m.base is None:
        return
    before: Counter[tuple[str, str, str]] = Counter()
    for scope, call in _scoped_calls(m.base):
        before.update((scope, ast.unparse(call.func), kw) for kw in _bounds(m, call))
    after: Counter[tuple[str, str, str]] = Counter()
    calls = list(_scoped_calls(m.tree))
    for scope, call in calls:
        after.update((scope, ast.unparse(call.func), kw) for kw in _bounds(m, call))
    for scope, callee, kw in [k for k in before if after[k] < before[k]]:
        for s, call in calls:
            same = (s, ast.unparse(call.func)) == (scope, callee)
            if same and kw not in _bounds(m, call) and not _forwards_kwargs(call):
                yield Hit(
                    RuleId.UNBOUNDED_EXTERNAL_CALL,
                    call,
                    Severity.MEDIUM,
                    0.9,
                    f"This change removes the explicit `{kw}=` from `{callee}`: "
                    "the call now relies on the library default, which may be no limit at all.",
                )


def unbounded_external_call(m: Module) -> Iterator[Hit]:
    functions: list[Function | None] = [None, *(f for f in ast.walk(m.tree) if isinstance(f, Function))]
    for fn in functions:
        clients = _clients(m, fn)
        roots = fn.body if fn else [s for s in m.tree.body if not isinstance(s, Function | ast.ClassDef)]
        calls = [n for n in _nodes(roots) if isinstance(n, ast.Call)]
        for call in calls:
            name = _callee(m, call, clients)
            if name and (why := _missing_timeout(m, call, name)):
                yield Hit(
                    RuleId.UNBOUNDED_EXTERNAL_CALL,
                    call,
                    Severity.MEDIUM,
                    0.9,
                    f"`{name}` {why}.",
                )
        for node in [*(fn.decorator_list if fn else []), *calls]:
            if why := _retry_without_stop(m, node):
                yield Hit(RuleId.UNBOUNDED_EXTERNAL_CALL, node, Severity.HIGH, 0.95, f"{why}.")
        if fn is not None:
            yield from _endless_retries(m, fn, clients)
    yield from _removed_bounds(m)


# --------------------------------------------------------------------------- ADG009

MUTABLE_CALLS = {
    "list",
    "dict",
    "set",
    "bytearray",
    "collections.defaultdict",
    "collections.deque",
    "collections.OrderedDict",
    "collections.Counter",
}
MUTATORS = {
    "append",
    "extend",
    "insert",
    "update",
    "setdefault",
    "add",
    "pop",
    "popitem",
    "remove",
    "discard",
    "clear",
    "__setitem__",
}


def _is_mutable(m: Module, expr: ast.expr) -> bool:
    if isinstance(expr, ast.List | ast.Dict | ast.Set | ast.ListComp | ast.DictComp | ast.SetComp):
        return True
    return isinstance(expr, ast.Call) and (m.qualname(expr.func) or "").removeprefix("builtins.") in MUTABLE_CALLS


def _is_name(expr: ast.AST | None, name: str) -> bool:
    return isinstance(expr, ast.Name) and expr.id == name


def _defaults(fn: Function) -> Iterator[tuple[str, ast.expr]]:
    positional = [*fn.args.posonlyargs, *fn.args.args]
    with_default = positional[len(positional) - len(fn.args.defaults) :]
    yield from ((a.arg, d) for a, d in zip(with_default, fn.args.defaults, strict=True))
    yield from ((a.arg, d) for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d is not None)


def _written_names(node: ast.AST) -> Iterator[tuple[ast.expr, ast.stmt]]:
    """(target, statement) for every assignment, augmented assignment and `del` target."""
    if isinstance(node, ast.Assign | ast.Delete):
        for t in node.targets:
            yield t, node
    elif isinstance(node, ast.AugAssign | ast.AnnAssign) and (isinstance(node, ast.AugAssign) or node.value):
        yield node.target, node


def _mutated_name(node: ast.AST) -> str | None:
    """`x` for a call like `x.append(...)`."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in MUTATORS:
        return node.func.value.id if isinstance(node.func.value, ast.Name) else None
    return None


def _mutates_or_returns(nodes: list[ast.AST], name: str) -> bool:
    for n in nodes:
        if _mutated_name(n) == name or (isinstance(n, ast.Return | ast.Yield) and _is_name(n.value, name)):
            return True
        for target, stmt in _written_names(n):
            if (isinstance(target, ast.Subscript) and _is_name(target.value, name)) or (
                isinstance(stmt, ast.AugAssign) and _is_name(target, name)
            ):
                return True
    return False


def _mutable_defaults(m: Module) -> Iterator[Hit]:
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        nodes = list(_nodes(fn.body))
        for name, default in _defaults(fn):
            if not _is_mutable(m, default):
                continue
            used = _mutates_or_returns(nodes, name)
            yield Hit(
                RuleId.MUTABLE_SHARED_STATE,
                default,
                Severity.HIGH if used else Severity.MEDIUM,
                0.95,
                f"Default `{name}={ast.unparse(default)}` is created once and shared by every call of `{fn.name}`"
                + (", which mutates or returns it" if used else "")
                + ": default to None and build a new value inside the function.",
            )


def _module_mutables(m: Module) -> set[str]:
    names = set()
    for stmt in m.tree.body:
        if isinstance(stmt, ast.Assign | ast.AnnAssign) and stmt.value is not None and _is_mutable(m, stmt.value):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names |= {t.id for t in targets if isinstance(t, ast.Name)}
    return names


def _shared_state_writes(fn: Function, mutables: set[str]) -> Iterator[tuple[ast.expr | ast.stmt, str]]:
    nodes = list(_nodes(fn.body))
    declared = {name for n in nodes if isinstance(n, ast.Global) for name in n.names}
    params = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}
    local = params | {t.id for n in nodes for t, _ in _written_names(n) if isinstance(t, ast.Name)}
    shared = (mutables - local) | declared
    for n in nodes:
        if (name := _mutated_name(n)) in shared and isinstance(n, ast.Call):
            yield n, name
        for target, stmt in _written_names(n):
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id in shared:
                yield stmt, target.value.id
            elif isinstance(target, ast.Name) and target.id in declared:
                yield stmt, target.id


def mutable_shared_state(m: Module) -> Iterator[Hit]:
    yield from _mutable_defaults(m)
    mutables = _module_mutables(m)
    for fn in request_handlers(m):
        for node, name in _shared_state_writes(fn, mutables):
            yield Hit(
                RuleId.MUTABLE_SHARED_STATE,
                node,
                Severity.MEDIUM,
                0.85,
                f"`{fn.name}` handles a request and writes module-level `{name}`, which every request and "
                "every user shares: keep per-request data on the request, in a ContextVar or in storage.",
            )


# --------------------------------------------------------------------------- ADG010

ALWAYS_UNSAFE = {
    "pickle.load",
    "pickle.loads",
    "_pickle.load",
    "_pickle.loads",
    "cPickle.load",
    "cPickle.loads",
    "dill.load",
    "dill.loads",
    "marshal.load",
    "marshal.loads",
    "shelve.open",
    "jsonpickle.decode",
    "pandas.read_pickle",
    "yaml.unsafe_load",
    "yaml.unsafe_load_all",
    "yaml.full_load",
    "yaml.full_load_all",
}
SAFE_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader"}
# Only an explicit unsafe flag is reported: torch>=2.6 already defaults to weights_only=True.
UNSAFE_FLAG = {"torch.load": ("weights_only", False), "numpy.load": ("allow_pickle", True)}


def _unsafe_reason(m: Module, call: ast.Call, name: str) -> str | None:
    if name in ALWAYS_UNSAFE:
        return f"`{name}` can execute code embedded in the data"
    if name in ("eval", "exec", "builtins.eval", "builtins.exec"):
        if call.args and not isinstance(call.args[0], ast.Constant):
            return f"`{name}` on a non-literal runs arbitrary code (restricting `__builtins__` does not sandbox it)"
        return None
    if name in ("yaml.load", "yaml.load_all"):
        loader = _kwarg(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
        if loader is None:
            return (
                f"`{name}` without `Loader=yaml.SafeLoader`: PyYAML < 6 falls back to a non-safe loader "
                "and PyYAML 6+ raises TypeError"
            )
        if m.qualname(loader) not in SAFE_LOADERS:
            return f"`{name}` with `{ast.unparse(loader)}` can construct arbitrary Python objects; use `yaml.safe_load`"
        return None
    if name in UNSAFE_FLAG:
        flag, unsafe = UNSAFE_FLAG[name]
        value = _kwarg(call, flag)
        if isinstance(value, ast.Constant) and value.value is unsafe:
            return f"`{name}({flag}={unsafe})` unpickles arbitrary objects"
    return None


def unsafe_deserialization(m: Module) -> Iterator[Hit]:
    for call in ast.walk(m.tree):
        if isinstance(call, ast.Call) and (name := m.qualname(call.func)):
            reason = _unsafe_reason(m, call, name)
            if reason:
                yield Hit(RuleId.UNSAFE_DESERIALIZATION, call, Severity.HIGH, 0.9, reason + ".")


# --------------------------------------------------------------------------- ADG011

Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
EXITS = {"sys.exit", "os._exit", "exit", "quit", "builtins.exit", "builtins.quit"}
NONE_COMPATIBLE = {
    "None",
    "Any",
    "object",
    "typing.Any",
    "typing.NoReturn",
    "typing.Never",
    "typing_extensions.Never",
    "typing_extensions.NoReturn",
}
DECLARATION_DECORATORS = {"typing.overload", "typing_extensions.overload", "abc.abstractmethod"}
ABSTRACT_BASES = {"abc.ABC", "typing.Protocol", "typing_extensions.Protocol"}
PAIRED_ACCESSORS = {"setter", "getter", "deleter", "register"}  # property parts, singledispatch


def _statement_lists(tree: ast.AST) -> Iterator[list[ast.stmt]]:
    for node in ast.walk(tree):
        for name in ("body", "orelse", "finalbody"):
            stmts = getattr(node, name, None)
            if isinstance(stmts, list) and stmts and isinstance(stmts[0], ast.stmt):
                yield stmts


def _without_docstring(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
    first = fn.body[0]
    return fn.body[1:] if isinstance(first, ast.Expr) and _is_str(first.value) else fn.body


def _raises_not_implemented(s: ast.stmt) -> bool:
    if not isinstance(s, ast.Raise) or s.exc is None:
        return False
    exc = s.exc.func if isinstance(s.exc, ast.Call) else s.exc
    return isinstance(exc, ast.Name) and exc.id == "NotImplementedError"


def _is_empty(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Body is only a docstring, `pass` or `...`: calling it returns None."""
    return all(
        isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
        for s in _without_docstring(fn)
    )


def _is_stub(fn: Definition) -> bool:
    """Empty, or only `raise NotImplementedError` / `return <constant>` after an optional docstring."""
    if isinstance(fn, ast.ClassDef):
        return False
    return _is_empty(fn) or all(
        _raises_not_implemented(s)
        or (isinstance(s, ast.Return) and (s.value is None or isinstance(s.value, ast.Constant)))
        for s in _without_docstring(fn)
    )


def _declares(m: Module, fn: Definition) -> bool:
    """@overload, @abstractmethod, or a property/singledispatch accessor: not a real redefinition."""
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        if m.qualname(target) in DECLARATION_DECORATORS or (
            isinstance(target, ast.Attribute) and target.attr in PAIRED_ACCESSORS
        ):
            return True
    return False


def _returns_value(m: Module, annotation: ast.expr | None) -> bool:
    """True when the return annotation excludes None (`-> float`, `-> dict[str, object]`)."""
    if annotation is None:
        return False
    if (text := _str_value(annotation)) is not None:
        try:
            annotation = ast.parse(text, mode="eval").body
        except SyntaxError:
            return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _returns_value(m, annotation.left) and _returns_value(m, annotation.right)
    if isinstance(annotation, ast.Subscript) and m.qualname(annotation.value) in ("typing.Union", "typing.Optional"):
        members = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
        return m.qualname(annotation.value) == "typing.Union" and all(_returns_value(m, e) for e in members)
    if isinstance(annotation, ast.Constant):
        return annotation.value is not None
    return m.qualname(annotation) not in NONE_COMPATIBLE


def _shadowing(m: Module, stmts: list[ast.stmt]) -> Iterator[Hit]:
    first: dict[str, Definition] = {}
    for s in stmts:
        if not isinstance(s, Definition):
            continue
        earlier = first.get(s.name)
        first[s.name] = s
        if earlier is None or _declares(m, s) or _declares(m, earlier):
            continue
        stub_over_real = _is_stub(s) and not _is_stub(earlier)
        yield Hit(
            RuleId.DEAD_OR_SHADOWED_CODE,
            s,
            Severity.HIGH if stub_over_real else Severity.MEDIUM,
            0.9,
            f"`{s.name}` is defined again here and replaces the definition on line {earlier.lineno}"
            + (", which has a real body, with a stub" if stub_over_real else "")
            + ": delete or rename one of them.",
        )


def _class_methods(classes: dict[str, ast.ClassDef], name: str, seen: frozenset[str] = frozenset()) -> set[str]:
    """Methods of a module class and of its bases that are classes in the same module."""
    cls = classes[name]
    methods = {s.name for s in cls.body if isinstance(s, ast.FunctionDef | ast.AsyncFunctionDef)}
    for b in cls.bases:
        if isinstance(b, ast.Name) and b.id in classes and b.id not in seen:
            methods |= _class_methods(classes, b.id, seen | {name})
    return methods


def _abstract_class(m: Module, cls: ast.ClassDef) -> bool:
    bases = [b.value if isinstance(b, ast.Subscript) else b for b in cls.bases]  # Protocol[T]
    return any(m.qualname(b) in ABSTRACT_BASES for b in bases) or any(k.arg == "metaclass" for k in cls.keywords)


def _stubs(m: Module) -> Iterator[Hit]:
    """Concrete functions that cannot work: an empty body under a return annotation that excludes
    None, or `raise NotImplementedError` overriding a method of a base class in this module."""
    classes = {c.name: c for c in m.tree.body if isinstance(c, ast.ClassDef)}
    owners: dict[int, ast.ClassDef] = {
        id(s): c for c in ast.walk(m.tree) if isinstance(c, ast.ClassDef) for s in c.body
    }
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) or _declares(m, fn):
            continue
        owner = owners.get(id(fn))
        if owner is not None and _abstract_class(m, owner):
            continue
        if fn.returns is not None and _is_empty(fn) and _returns_value(m, fn.returns):
            reason = f"is annotated `-> {ast.unparse(fn.returns)}` but its body is empty, so it returns None"
        elif _is_stub(fn) and owner is not None and owner.name in classes:
            inherited = set().union(
                *(_class_methods(classes, b.id) for b in owner.bases if isinstance(b, ast.Name) and b.id in classes)
            )
            if fn.name not in inherited:
                continue
            reason = "overrides a base-class method with a stub, so every call on this class fails"
        else:
            continue
        yield Hit(
            RuleId.DEAD_OR_SHADOWED_CODE,
            fn,
            Severity.MEDIUM,
            0.85,
            f"`{fn.name}` {reason}: implement it or remove the placeholder.",
        )


def _ends_block(m: Module, s: ast.stmt) -> bool:
    if isinstance(s, ast.Return | ast.Raise | ast.Continue | ast.Break):
        return True
    return isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and m.qualname(s.value.func) in EXITS


def _unreachable(m: Module, stmts: list[ast.stmt]) -> Iterator[Hit]:
    for before, s in pairwise(stmts):
        if not _ends_block(m, before):
            continue
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Yield | ast.YieldFrom)):  # `return; yield`
            yield _dead_hit(s, f"the `{ast.unparse(before).splitlines()[0][:60]}` above always leaves this block")
        break
    for s in stmts:
        if isinstance(s, ast.If | ast.While) and isinstance(s.test, ast.Constant) and not s.test.value:
            yield _dead_hit(s.body[0], f"`{ast.unparse(s.test)}` is always false")


def _dead_hit(dead: ast.stmt, why: str) -> Hit:
    has_call = any(isinstance(n, ast.Call) for n in ast.walk(dead))
    return Hit(
        RuleId.DEAD_OR_SHADOWED_CODE,
        dead,
        Severity.MEDIUM if has_call else Severity.LOW,
        0.95,
        f"Unreachable code: {why}.",
    )


def dead_or_shadowed_code(m: Module) -> Iterator[Hit]:
    for stmts in _statement_lists(m.tree):
        yield from _shadowing(m, stmts)
        yield from _unreachable(m, stmts)
    yield from _stubs(m)


# --------------------------------------------------------------------------- ADG012

SYSTEM_ROLES = {"system", "developer"}
CHAT_CALLS = (["chat", "completions", "create"], ["chat", "completions", "parse"], ["chat", "completions", "stream"])
LANGCHAIN_SYSTEM = (".SystemMessage", ".SystemMessagePromptTemplate.from_template")


def _system_contents(messages: ast.expr | None) -> Iterator[ast.expr]:
    """`[{"role": "system", "content": X}]` or LangChain's `[("system", X)]` -> X."""
    if not isinstance(messages, ast.List | ast.Tuple):
        return
    for item in messages.elts:
        if isinstance(item, ast.Dict):
            fields = {_str_value(k): v for k, v in zip(item.keys, item.values, strict=True) if k is not None}
            if _str_value(fields.get("role")) in SYSTEM_ROLES and "content" in fields:
                yield fields["content"]
        elif isinstance(item, ast.Tuple) and len(item.elts) == 2 and _str_value(item.elts[0]) in SYSTEM_ROLES:
            yield item.elts[1]


def _prompt_sinks(m: Module, fn: Function, call: ast.Call) -> Iterator[tuple[ast.expr, str]]:
    """(value, where) for every instruction-level argument of an LLM call."""
    attrs = _chain(call.func)[1]
    name = m.qualname(call.func) or ""
    if attrs[-2:] in (["messages", "create"], ["messages", "stream"]) and (v := _kwarg(call, "system")):
        yield v, "`system=`"
    if attrs[-3:] in CHAT_CALLS:
        messages = _kwarg(call, "messages")
        if isinstance(messages, ast.Name):
            messages = _last_assignment(fn, messages.id, call.lineno)
        yield from ((v, "a system message") for v in _system_contents(messages))
    if attrs[-2:] == ["responses", "create"] and (v := _kwarg(call, "instructions")):
        yield v, "`instructions=`"
    if v := _kwarg(call, "system_instruction"):
        yield v, "`system_instruction=`"
    langchain = name.startswith("langchain")
    if langchain and name.endswith(LANGCHAIN_SYSTEM) and (v := _kwarg(call, "content") or next(iter(call.args), None)):
        yield v, f"`{name.rsplit('.', 1)[-1]}`"
    if langchain and name.endswith(".from_messages") and call.args:
        yield from ((v, "a system message") for v in _system_contents(call.args[0]))


def prompt_injection_sink(m: Module) -> Iterator[Hit]:
    handlers = {id(f) for f in request_handlers(m)}
    for fn in ast.walk(m.tree):
        if not isinstance(fn, Function):
            continue
        body = list(_nodes(fn.body))
        taint: Taint | None = None
        for call in (n for n in body if isinstance(n, ast.Call)):
            for value, where in _prompt_sinks(m, fn, call):
                taint = taint or Taint(m, fn, id(fn) in handlers, body, external_text=True, clients=_clients(m, fn))
                if not taint.tainted(value):
                    continue
                with_tools = _kwarg(call, "tools") is not None
                yield Hit(
                    RuleId.PROMPT_INJECTION_SINK,
                    call,
                    Severity.CRITICAL if with_tools else Severity.HIGH,
                    0.75,
                    f"Outside text (`{ast.unparse(value)[:60]}`) is put into {where}, where the model treats it "
                    "as instructions: keep it in a user message"
                    + (", and note this call also offers tools the injected text could invoke." if with_tools else "."),
                )
                break


DETECTORS: tuple[Callable[[Module], Iterator[Hit]], ...] = (
    silent_exception,
    blocking_io_in_async,
    unresolvable_import,
    sql_injection,
    ssrf_unvalidated_url,
    hardcoded_secret,
    orm_query_in_loop,
    unbounded_external_call,
    mutable_shared_state,
    unsafe_deserialization,
    dead_or_shadowed_code,
    prompt_injection_sink,
)
