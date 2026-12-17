"""Project context: declared distributions and first-party packages, read from a FileSource."""

from __future__ import annotations

import fnmatch
import posixpath
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from importlib import metadata
from typing import Any

from agent_diff_guard.sources import FileSource

__all__ = ["IMPORT_ALIASES", "ProjectContext", "load_project", "normalize_dist"]

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_EGG = re.compile(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)")
_REQUIREMENTS_FILE = re.compile(r"^(requirements[^/]*\.txt|requirements/[^/]+\.txt)$")
_MAX_INCLUDE_DEPTH = 10
# Only ``-r`` includes are followed: ``-c`` constraint files pin versions but install nothing.
_INCLUDE = re.compile(r"^(?:-r|--requirement)[=\s]\s*(\S+)")

IMPORT_ALIASES: Mapping[str, tuple[str, ...]] = {
    "yaml": ("pyyaml",),
    "jwt": ("pyjwt",),
    "dateutil": ("python-dateutil",),
    "bs4": ("beautifulsoup4",),
    "PIL": ("pillow",),
    "sklearn": ("scikit-learn",),
    "cv2": ("opencv-python*", "opencv-contrib-python*"),
    "dotenv": ("python-dotenv",),
    "attr": ("attrs",),
    "google": ("google-*", "protobuf"),
    "psycopg2": ("psycopg2*",),
    "magic": ("python-magic",),
    "multipart": ("python-multipart",),
    "jose": ("python-jose",),
    "slugify": ("python-slugify",),
    "Crypto": ("pycryptodome",),
    "bson": ("pymongo",),
    "MySQLdb": ("mysqlclient",),
    "docx": ("python-docx",),
    "telegram": ("python-telegram-bot",),
}


def normalize_dist(name: str) -> str:
    """PEP 503 normalisation: lowercase, runs of ``-_.`` become ``-``."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True, slots=True)
class ProjectContext:
    declared: frozenset[str]
    """Normalised names of declared distributions."""
    first_party: frozenset[str]
    """Top-level importable names provided by the repository itself."""
    has_manifest: bool

    def provides(self, top_level: str) -> bool:
        """True if a declared distribution plausibly provides the import ``top_level``."""
        if top_level in self.first_party:
            return True
        candidates = {normalize_dist(top_level)}
        candidates.update(normalize_dist(d) for d in _installed_distributions(top_level))
        if any(candidate in self.declared for candidate in candidates):
            return True
        patterns = IMPORT_ALIASES.get(top_level, ())
        return any(
            fnmatch.fnmatchcase(dist, pattern) for pattern in patterns for dist in self.declared
        )


@lru_cache(maxsize=1)
def _packages_distributions() -> Mapping[str, list[str]]:
    return metadata.packages_distributions()


def _installed_distributions(top_level: str) -> list[str]:
    return list(_packages_distributions().get(top_level, []))


def load_project(source: FileSource) -> ProjectContext:
    files = source.list_files()
    declared: set[str] = set()
    has_manifest = False
    project_name: str | None = None

    pyproject = source.read("pyproject.toml") if "pyproject.toml" in files else None
    if pyproject is not None:
        try:
            data = tomllib.loads(pyproject)
        except tomllib.TOMLDecodeError:
            data = {}
        names, project_name, found = _pyproject_dependencies(data)
        declared.update(names)
        has_manifest = has_manifest or found

    for path in files:
        if _REQUIREMENTS_FILE.match(path):
            has_manifest = True
            declared.update(_requirements(source, path, seen=set()))

    first_party = _first_party(files)
    if project_name:
        first_party.add(project_name.replace("-", "_"))
    return ProjectContext(
        declared=frozenset(normalize_dist(d) for d in declared),
        first_party=frozenset(first_party),
        has_manifest=has_manifest,
    )


def _requirement_name(spec: str) -> str | None:
    match = _REQ_NAME.match(spec)
    return match.group(1) if match else None


def _pyproject_dependencies(data: Mapping[str, Any]) -> tuple[set[str], str | None, bool]:
    names: set[str] = set()
    found = False
    project = data.get("project")
    project_name: str | None = None
    if isinstance(project, dict):
        name = project.get("name")
        project_name = name if isinstance(name, str) else None
        if "dependencies" in project or "optional-dependencies" in project:
            found = True
        names.update(_spec_names(project.get("dependencies", [])))
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group in optional.values():
                names.update(_spec_names(group))
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        found = True
        for group in groups.values():
            names.update(_spec_names(group))
    poetry = data.get("tool", {}).get("poetry")
    if isinstance(poetry, dict):
        tables: list[Any] = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
        poetry_groups = poetry.get("group", {})
        if isinstance(poetry_groups, dict):
            tables.extend(
                g.get("dependencies") for g in poetry_groups.values() if isinstance(g, dict)
            )
        for table in tables:
            if isinstance(table, dict):
                found = True
                names.update(key for key in table if key.lower() != "python")
    return names, project_name, found


def _spec_names(specs: object) -> Iterable[str]:
    if not isinstance(specs, list):
        return
    for spec in specs:
        if isinstance(spec, str) and (name := _requirement_name(spec)):
            yield name


def _requirements(source: FileSource, path: str, seen: set[str], depth: int = 0) -> set[str]:
    if path in seen or depth > _MAX_INCLUDE_DEPTH:
        return set()
    seen.add(path)
    text = source.read(path)
    if text is None:
        return set()
    names: set[str] = set()
    base = posixpath.dirname(path)
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        include = _INCLUDE.match(line)
        if include:
            target = posixpath.normpath(posixpath.join(base, include.group(1)))
            names.update(_requirements(source, target, seen, depth + 1))
            continue
        egg = _EGG.search(line)
        if egg:
            names.add(egg.group(1))
            continue
        if line.startswith("-") or "://" in line.split("@", 1)[0]:
            continue
        if name := _requirement_name(line):
            names.add(name)
    return names


def _first_party(files: Iterable[str]) -> set[str]:
    tops: set[str] = set()
    for path in files:
        if not (path.endswith(".py") or path.endswith(".pyi")):
            continue
        parts = path.split("/")
        if parts[0] == "src" and len(parts) > 1:
            parts = parts[1:]
        head = parts[0]
        tops.add(head.rsplit(".", 1)[0] if len(parts) == 1 else head)
    return tops
