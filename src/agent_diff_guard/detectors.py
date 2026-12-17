"""The six pass-1 rules. Each detector is a pure function of one parsed module and yields Hits;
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
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TypeGuard

from agent_diff_guard.models import RuleId, Severity
from agent_diff_guard.project import ProjectContext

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

    @classmethod
    def build(cls, path: str, tree: ast.Module, project: ProjectContext, siblings: frozenset[str]) -> Module:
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
        return cls(path, tree, aliases, constants, project, siblings)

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


def _coroutine_body(fn: ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """Nodes that run on the event loop: skips nested def/lambda/class bodies."""
    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
            stack.extend(ast.iter_child_nodes(node))


def blocking_io_in_async(m: Module) -> Iterator[Hit]:
    for fn in ast.walk(m.tree):
        if not isinstance(fn, ast.AsyncFunctionDef):
            continue
        body = list(_coroutine_body(fn))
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


DETECTORS: tuple[Callable[[Module], Iterator[Hit]], ...] = (
    silent_exception,
    blocking_io_in_async,
    unresolvable_import,
    sql_injection,
    hardcoded_secret,
    unsafe_deserialization,
)
