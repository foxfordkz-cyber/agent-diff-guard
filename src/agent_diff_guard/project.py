"""What a repository declares: its distributions (pyproject.toml, requirements*.txt) and its own
top-level packages. Used by ADG003. Pure functions of file contents, no network, no environment."""

from __future__ import annotations

import re
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_EGG = re.compile(r"#egg=([A-Za-z0-9][A-Za-z0-9._-]*)")

# Import names whose distribution is named differently. Keys are import names; values are
# normalised distribution names (a prefix ending in '-' matches any distribution starting with it).
IMPORT_TO_DIST: dict[str, tuple[str, ...]] = {
    "yaml": ("pyyaml",),
    "jwt": ("pyjwt",),
    "dateutil": ("python-dateutil",),
    "bs4": ("beautifulsoup4",),
    "PIL": ("pillow",),
    "sklearn": ("scikit-learn",),
    "cv2": ("opencv-python", "opencv-contrib-python", "opencv-python-headless"),
    "dotenv": ("python-dotenv",),
    "attr": ("attrs",),
    "google": ("google-", "protobuf"),
    "psycopg2": ("psycopg2", "psycopg2-binary"),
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


def normalize(dist: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", dist).lower()


def is_manifest(path: str) -> bool:
    p = PurePosixPath(path)
    if path == "pyproject.toml":
        return True
    in_req_dir = len(p.parts) == 2 and p.parts[0] == "requirements"
    return p.suffix == ".txt" and ((len(p.parts) == 1 and p.name.startswith("requirements")) or in_req_dir)


def _requirement_names(lines: Iterable[str]) -> set[str]:
    names: set[str] = set()
    for raw in lines:
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if egg := _EGG.search(line):
            names.add(normalize(egg.group(1)))
        elif line.startswith("-"):  # -r/-c includes are separate manifest files; other options ignored
            continue
        elif "://" not in line.split("@", 1)[0] and (m := _NAME.match(line)):
            names.add(normalize(m.group(1)))
    return names


def _pyproject_names(text: str) -> set[str]:
    data: dict[str, Any] = tomllib.loads(text)
    reqs: list[str] = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        reqs += group
    for group in data.get("dependency-groups", {}).values():
        reqs += [r for r in group if isinstance(r, str)]  # skip {include-group = ...}
    names = _requirement_names(reqs)
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    names |= {normalize(name) for table in tables for name in table if name != "python"}
    return names


@dataclass(frozen=True)
class ProjectContext:
    has_manifest: bool
    declared: frozenset[str]  # normalised distribution names
    first_party: frozenset[str]  # top-level import names that live in the repository

    @classmethod
    def from_files(cls, files: Mapping[str, str]) -> ProjectContext:
        """``files`` maps POSIX paths to text. Only manifests and repo layout are read."""
        declared: set[str] = set()
        manifests = [p for p in files if is_manifest(p)]
        for path in manifests:
            if path == "pyproject.toml":
                declared |= _pyproject_names(files[path])
            else:
                declared |= _requirement_names(files[path].splitlines())
        first_party: set[str] = set()
        for path in files:
            parts = PurePosixPath(path).parts
            if parts[:1] == ("src",):
                parts = parts[1:]
            if len(parts) == 1 and parts[0].endswith(".py"):
                first_party.add(parts[0].removesuffix(".py"))
            elif len(parts) > 1 and path.endswith(".py"):
                first_party.add(parts[0])
        return cls(bool(manifests), frozenset(declared), frozenset(first_party))

    def resolves(self, top_level: str) -> bool:
        if top_level in sys.stdlib_module_names or top_level in self.first_party:
            return True
        if normalize(top_level) in self.declared:
            return True
        return any(
            d == want or (want.endswith("-") and d.startswith(want))
            for want in IMPORT_TO_DIST.get(top_level, ())
            for d in self.declared
        )
