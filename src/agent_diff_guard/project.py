"""What the code around a file declares: distributions in its manifests, and modules it can import
from the repository. Used by ADG003. Only file contents are read: no network, no environment, and
nothing from the repository is executed (`setup.py` is parsed, not run).

A file is resolved against every directory from its own up to the repository root, so a package in
a monorepo sees its own manifest and the root's. When a manifest says dependencies exist but not
which ones (`dynamic = ["dependencies"]`, a computed `install_requires`), the context is marked
`incomplete` and ADG003 stays quiet for that file instead of guessing.
"""

from __future__ import annotations

import ast
import configparser
import re
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Protocol

from agent_diff_guard.packages import IMPORT_TO_DIST, OTHER_STDLIB

_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_EGG = re.compile(r"#egg=([A-Za-z0-9][A-Za-z0-9._-]*)")
_VCS = re.compile(r"^(?:-e\s+)?(?:git|hg|bzr|svn)\+\S+?/([A-Za-z0-9][\w.-]*?)(?:\.git)?(?:@[^/\s]*)?(?:#\S*)?$")
_REQUIREMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*([<>=!~;@(].*)?$", re.DOTALL)

_TEST_CODE = re.compile(r"(^|/)tests?/|(^|/)(test_[^/]*|[^/]*_test|tests|conftest)\.py$")
_TEST_DATA = re.compile(r"(^|/)(tests?/([^/]+/)*(data|test_?data|test-data)|test_?data)/")
# Not `vendor/`: in a shop that is a package about its suppliers.
_THIRD_PARTY_COPY = re.compile(r"(^|/)(_vendor|_?vendored|third_party)/")
SOURCE_ROOTS = ("", "src", "lib", "python")
LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml")
CONDA_FILES = ("environment.yml", "environment.yaml")
BUILD_SCRIPTS = {"setup.py", "hatch_build.py"}


class Files(Protocol):
    def read(self, path: str) -> str | None:
        """Text of a repository file, or None if it does not exist."""

    def entries(self, directory: str) -> tuple[frozenset[str], frozenset[str]]:
        """(file names, names of subdirectories that hold Python files) in `directory` ('' = root)."""


def is_test_code(path: str) -> bool:
    return bool(_TEST_CODE.search(path))


def is_third_party_copy(path: str) -> bool:
    """`pip/_vendor/urllib3/...`: the source of another project, copied in as it is."""
    return bool(_THIRD_PARTY_COPY.search(path))


def is_test_data(path: str) -> bool:
    """A Python file that a test reads and does not run: `tests/data/cases/raw_string.py`, input for a formatter.
    A module of tests in a directory of that name (`tests/data/test_loader.py`) is not one."""
    name = PurePosixPath(path).name
    return bool(_TEST_DATA.search(path)) and not (_TEST_CODE.search(f"/{name}") or name == "__init__.py")


def normalize(dist: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", dist).lower()


# --------------------------------------------------------------------------- manifests


def _requirement_names(lines: Iterable[str]) -> set[str]:
    names: set[str] = set()
    for raw in lines:
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if egg := _EGG.search(line):
            names.add(normalize(egg.group(1)))
        elif vcs := _VCS.match(line):  # `git+https://host/org/name.git@ref`
            names.add(normalize(vcs.group(1)))
        elif line.startswith("-"):  # -r/-c includes are separate manifest files; other options ignored
            continue
        elif "://" not in line.split("@", 1)[0] and (m := _NAME.match(line)):
            names.add(normalize(m.group(1)))
    return names


def _toml(text: str) -> dict[str, Any]:
    """ValueError for anything `tomllib` does not take, valid TOML nested deeper than it can follow included."""
    try:
        return tomllib.loads(text)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _table(value: Any, *keys: str) -> dict[str, Any]:
    """Nested table, or {} when a level is missing or is not a table."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _tool_dependencies(table: dict[str, Any]) -> Iterator[str]:
    """Requirement strings under any `*dependencies` key of `[tool.*]`: Poetry (and its groups and
    legacy dev-dependencies), uv, PDM, Hatch environments, Pixi."""
    tables = [table]
    while tables:  # not recursive: a file can nest tables deeper than the interpreter's stack
        for key, value in tables.pop().items():
            if key.endswith("dependencies"):
                yield from _strings(value)
                if isinstance(value, dict):
                    for name, spec in value.items():
                        listed = _strings(spec)
                        yield from listed or ([name] if name != "python" else [])
            elif isinstance(value, dict):
                tables.append(value)


@dataclass
class _Declared:
    names: set[str] = field(default_factory=set)
    found: bool = False  # at least one file that declares dependencies
    test_paths: list[str] = field(default_factory=list)  # pytest's `pythonpath`
    listed: bool = False  # some file lists the runtime dependencies literally
    computed: str | None = None  # a file says there are dependencies, but not which
    broken: str | None = None  # a manifest that cannot be read
    locked: set[str] = field(default_factory=set)
    problems: list[tuple[str, str]] = field(default_factory=list)  # (path, message): unreadable manifests

    @property
    def incomplete(self) -> str | None:
        """Why the declared names may not be all of them."""
        return self.broken or (None if self.listed else self.computed)


def _inside(path: str) -> bool:
    return not path.startswith("/") and ".." not in PurePosixPath(path).parts


def _clean(path: str) -> str:
    """`./src/` -> `src`, `.` -> ``."""
    text = PurePosixPath(path).as_posix()
    return "" if text == "." else text


def _read_pyproject(out: _Declared, files: Files, directory: str, path: str, text: str) -> None:
    try:
        data = _toml(text)
    except ValueError as exc:
        out.broken = f"{path} is not valid TOML"
        out.problems.append((path, f"invalid TOML: {exc}; imports that depend on it were not checked (ADG003)"))
        return
    project, tool = _table(data, "project"), _table(data, "tool")
    paths = _table(tool, "pytest", "ini_options").get("pythonpath")
    out.test_paths = [_clean(p) for p in ([paths] if isinstance(paths, str) else _strings(paths)) if _inside(p)]
    requirements = _strings(project.get("dependencies"))
    for group in _table(project, "optional-dependencies").values():
        requirements += _strings(group)
    for group in _table(data, "dependency-groups").values():
        requirements += _strings(group)  # skips {include-group = ...}: the group itself is read
    tool_requirements = list(_tool_dependencies(tool))
    if project or requirements or tool_requirements:  # else: only tool settings, says nothing about dependencies
        out.found = True
    requirements += tool_requirements + _strings(_table(data, "build-system").get("requires"))
    if isinstance(name := project.get("name") or _table(tool, "poetry").get("name"), str):
        requirements.append(name)
    out.names |= _requirement_names(requirements)
    if "dependencies" not in _strings(project.get("dynamic")):
        out.listed |= bool(project) or "dependencies" in _table(tool, "poetry")
        return
    source = _table(tool, "setuptools", "dynamic", "dependencies").get("file")
    paths = [source] if isinstance(source, str) else _strings(source)
    texts = [files.read(_join(directory, _clean(p))) if _inside(p) else None for p in paths]
    for t in texts:
        out.names |= _requirement_names((t or "").splitlines())
    if paths and None not in texts:
        out.listed = True
    else:
        out.computed = f"{path} declares `dynamic` dependencies"


_SCRIPT = re.compile(r"(?m)^# /// script[ \t]*\r?\n((?:#(?: .*)?\r?\n)+?)# ///[ \t]*$")


def _script_dependencies(text: str) -> set[str] | None:
    """Those of a PEP 723 block (`# /// script`), or None when the file has none that can be read."""
    block = _SCRIPT.search(text)
    if block is None:
        return None
    try:
        data = _toml("\n".join(line[2:] for line in block[1].splitlines()))
    except ValueError:
        return None
    return _requirement_names(_strings(data.get("dependencies"))) if "dependencies" in data else None


def _read_setup_py(out: _Declared, text: str, path: str) -> None:
    """Every string in a list, tuple or set literal that reads like a requirement, wherever it is in
    the file: `install_requires`, `extras_require`, lists built up in variables."""
    out.found = True
    try:
        tree = ast.parse(text)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        setups = [c for c in calls if ast.unparse(c.func).rpartition(".")[2] == "setup"]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        out.computed = f"{path} cannot be parsed"
        return
    literals = [
        e.value
        for n in ast.walk(tree)
        if isinstance(n, ast.List | ast.Tuple | ast.Set)
        for e in n.elts
        if isinstance(e, ast.Constant) and isinstance(e.value, str) and _REQUIREMENT.match(e.value)
    ]
    out.names |= _requirement_names(literals)
    for call in setups:
        for kw in call.keywords:
            if kw.arg == "install_requires" and _is_literal_list(tree, kw.value):
                out.listed = True
            elif kw.arg in (None, "install_requires"):
                out.computed = f"{path} computes its dependencies"


def _is_literal_list(tree: ast.Module, value: ast.expr) -> bool:
    """A literal, or a module-level name only ever bound to one."""
    if isinstance(value, ast.Name):
        bound = [
            s.value
            for s in tree.body
            if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == value.id for t in s.targets)
        ]
        return bool(bound) and all(isinstance(v, ast.List | ast.Tuple) for v in bound)
    return isinstance(value, ast.List | ast.Tuple)


def _read_ini(out: _Declared, text: str, path: str) -> None:
    """setup.cfg `[options]` and tox.ini `deps`."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        out.problems.append((path, f"cannot be read as INI: {str(exc).splitlines()[0]}"))
        return
    for section in parser.sections():
        for key, value in parser.items(section):
            declares = (section == "options" and key in ("install_requires", "tests_require", "setup_requires")) or (
                section == "options.extras_require"
            )
            if declares:
                out.found = True
                out.listed |= key == "install_requires"
            if declares or (section.startswith("testenv") and key == "deps"):
                # tox prefixes a line with its factors: `py312: pytest`
                lines = [re.sub(r"^[\w{},.!-]+:\s+", "", ln.strip()) for ln in value.splitlines()]
                out.names |= _requirement_names(ln for ln in lines if not ln.startswith("{"))


def _read_lock(out: _Declared, text: str) -> None:
    try:
        data = _toml(text)
    except ValueError:
        return  # only used to soften a finding, so a broken lockfile changes nothing else
    packages = data.get("package", data.get("packages", []))
    out.locked |= {
        normalize(p["name"])
        for p in (packages if isinstance(packages, list) else [])
        if isinstance(p, dict) and isinstance(p.get("name"), str)
    }


def _join(directory: str, name: str) -> str:
    return f"{directory}/{name}" if directory else name


_PARTIAL = re.compile(r"dev|test|doc|lint|constraint")  # requirement files that never list the runtime set


def _is_requirements(name: str) -> bool:
    return name.endswith((".txt", ".in")) and ("requirements" in name or "constraints" in name)


def _declared_in(files: Files, directory: str) -> _Declared:
    out = _Declared()
    names, _ = files.entries(directory)
    req_files = [_join(directory, n) for n in names if _is_requirements(n)]
    for sub in ("requirements", "requirements/extras"):
        req_dir = _join(directory, sub)
        req_files += [_join(req_dir, n) for n in files.entries(req_dir)[0] if n.endswith((".txt", ".in"))]
    for path in req_files:
        out.found = True
        out.listed |= not _PARTIAL.search(PurePosixPath(path).name)
        out.names |= _requirement_names((files.read(path) or "").splitlines())

    def text_of(name: str) -> str | None:
        text = files.read(_join(directory, name)) if name in names else None
        return text.removeprefix("\ufeff") if text is not None else None

    if (text := text_of("pyproject.toml")) is not None:
        _read_pyproject(out, files, directory, _join(directory, "pyproject.toml"), text)
    if (text := text_of("setup.py")) is not None:
        _read_setup_py(out, text, _join(directory, "setup.py"))
    for name in ("setup.cfg", "tox.ini"):
        if (text := text_of(name)) is not None:
            _read_ini(out, text, _join(directory, name))
    if (text := text_of("Pipfile")) is not None:
        _read_pipfile(out, text, _join(directory, "Pipfile"))
    for name in CONDA_FILES:
        if (text := text_of(name)) is not None:
            out.found = out.listed = True
            out.names |= _requirement_names(m.group(1) for m in _CONDA_ITEM.finditer(text))
    for name in LOCKFILES:
        if (text := text_of(name)) is not None:
            _read_lock(out, text)
    return out


_CONDA_ITEM = re.compile(r"^\s*-\s*[\"']?(?:[\w-]+::)?([\w.\[\]-]+)", re.MULTILINE)  # `- conda-forge::numpy=2.1`


def _read_pipfile(out: _Declared, text: str, path: str) -> None:
    out.found = True
    try:
        data = _toml(text)
    except ValueError as exc:
        out.broken = f"{path} is not valid TOML"
        out.problems.append((path, f"invalid TOML: {exc}; imports that depend on it were not checked (ADG003)"))
        return
    out.listed = True
    out.names |= {normalize(n) for key in ("packages", "dev-packages") for n in _table(data, key)}


# --------------------------------------------------------------------------- resolution


@dataclass(frozen=True)
class ProjectContext:
    has_manifest: bool
    declared: frozenset[str]  # normalised distribution names
    first_party: frozenset[str]  # top-level import names that live in the repository
    locked: frozenset[str] = frozenset()  # distributions a lockfile pins (direct or transitive)
    incomplete: str | None = None  # why the declared names may not be all of them

    @property
    def checkable(self) -> bool:
        """Whether "not declared" can be told from "declared somewhere we cannot read"."""
        return self.has_manifest and self.incomplete is None

    def resolves(self, top_level: str) -> bool:
        if top_level in sys.stdlib_module_names or top_level in OTHER_STDLIB or top_level in self.first_party:
            return True
        return _provided(top_level, self.declared)

    def only_locked(self, top_level: str) -> bool:
        """Installed as a dependency of a dependency, but not declared."""
        return _provided(top_level, self.locked)


def _provided(top_level: str, dists: frozenset[str]) -> bool:
    name = normalize(top_level)
    if _affixed(name) & dists:
        return True
    # `zxingcpp` from zxing-cpp: PyPI refuses a new name that differs from an existing one only in separators
    if name.replace("-", "") in {d.replace("-", "") for d in dists}:
        return True
    wanted = IMPORT_TO_DIST.get(top_level, ())
    return any(d == want or (want.endswith("-") and d.startswith(want)) for want in wanted for d in dists)


def _affixed(name: str) -> set[str]:
    """The usual ways a distribution decorates its import name: `slugify` -> python-slugify."""
    return {name, f"python-{name}", f"py{name}", f"py-{name}", f"{name}-python", f"{name}-py", f"django-{name}"}


class Projects:
    """Per-file contexts for one scan; each directory is read once."""

    def __init__(self, files: Files) -> None:
        self.files = files
        self._declared: dict[str, _Declared] = {}
        self._modules: dict[str, frozenset[str]] = {}

    @property
    def problems(self) -> list[tuple[str, str]]:
        return sorted({p for d in self._declared.values() for p in d.problems})

    def _modules_in(self, directory: str) -> frozenset[str]:
        if directory not in self._modules:
            names, packages = self.files.entries(directory)
            stems = {n.removesuffix(".py") for n in names if n.endswith(".py")}
            self._modules[directory] = frozenset(stems | packages)
        return self._modules[directory]

    def _modules_below(self, directory: str, depth: int) -> set[str]:
        found: set[str] = set()
        for name in self.files.entries(directory)[1]:
            child = _join(directory, name)
            found |= self._modules_in(child)
            if depth > 1:
                found |= self._modules_below(child, depth - 1)
        return found

    def for_file(self, path: str) -> ProjectContext:
        parents = ["" if str(p) == "." else p.as_posix() for p in PurePosixPath(path).parents]
        declared: list[_Declared] = []
        first_party: set[str] = set()
        for directory in parents:
            if directory not in self._declared:
                self._declared[directory] = _declared_in(self.files, directory)
            declared.append(self._declared[directory])
            test_paths = self._declared[directory].test_paths if is_test_code(path) else ()
            for root in (*SOURCE_ROOTS, *test_paths):
                first_party |= self._modules_in(_join(directory, root) if root else directory)
        if is_test_code(path):  # sample apps that a fixture puts on sys.path: tests/apps/cliapp
            first_party |= self._modules_below(parents[0], depth=2)
        names = set().union(*(d.names for d in declared))
        if PurePosixPath(path).name in BUILD_SCRIPTS:
            names |= {"setuptools", "wheel", "hatchling"}
        script = _script_dependencies(self.files.read(path) or "")
        names |= script or set()
        return ProjectContext(
            has_manifest=script is not None or any(d.found for d in declared),
            declared=frozenset(names),
            first_party=frozenset(first_party),
            locked=frozenset().union(*(d.locked for d in declared)),
            incomplete=next((d.incomplete for d in declared if d.incomplete), None),
        )
