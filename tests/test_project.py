from __future__ import annotations

from agent_diff_guard.project import load_project, normalize_dist
from agent_diff_guard.sources import InMemorySource


def test_normalize_dist() -> None:
    assert normalize_dist("Scikit_Learn") == "scikit-learn"
    assert normalize_dist("zope.interface") == "zope-interface"


def test_pyproject_sections_and_first_party() -> None:
    pyproject = """
[project]
name = "acme-billing"
dependencies = ["Requests[socks]>=2", "pydantic ; python_version >= '3.11'"]
[project.optional-dependencies]
dev = ["pytest"]
[dependency-groups]
lint = ["ruff"]
[tool.poetry.dependencies]
python = "^3.11"
celery = "*"
[tool.poetry.group.docs.dependencies]
mkdocs = "*"
"""
    source = InMemorySource(
        {"pyproject.toml": pyproject, "src/acme/core.py": "", "scripts/tool.py": ""}
    )
    project = load_project(source)
    assert project.has_manifest
    assert {"requests", "pydantic", "pytest", "ruff", "celery", "mkdocs"} <= project.declared
    assert {"acme", "scripts", "acme_billing"} <= project.first_party
    assert project.provides("requests")
    assert project.provides("acme")
    assert not project.provides("left_pad")


def test_requirements_includes_options_and_urls() -> None:
    files = {
        "requirements.txt": "-r requirements/base.txt\n--index-url https://x\nflask==3.0  # web\n",
        "requirements/base.txt": (
            "-c ../constraints.txt\n"
            "git+https://github.com/org/repo.git#egg=internal-lib\n"
            "https://files.example.com/pkg.whl\n"
            "Django>=5\n"
        ),
        "constraints.txt": "urllib3<3\n",
        "requirements-dev.txt": "pytest\n",
    }
    project = load_project(InMemorySource(files))
    assert project.has_manifest
    assert {"flask", "django", "internal-lib", "pytest"} <= project.declared
    assert "urllib3" not in project.declared  # constraints pin versions but install nothing


def test_import_alias_table() -> None:
    files = {"requirements.txt": "PyYAML\nbeautifulsoup4\nopencv-python-headless\n"}
    project = load_project(InMemorySource(files))
    assert project.provides("yaml")
    assert project.provides("bs4")
    assert project.provides("cv2")


def test_no_manifest() -> None:
    project = load_project(InMemorySource({"app.py": "import x\n"}))
    assert not project.has_manifest
    assert project.first_party == frozenset({"app"})


def test_invalid_toml_is_tolerated() -> None:
    project = load_project(InMemorySource({"pyproject.toml": "[project\nname="}))
    assert project.declared == frozenset()
