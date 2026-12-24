"""ADG003 against the ways real repositories declare dependencies and lay out code. Each case here
was a false alarm (or a silent miss) on a published package or in a repository layout users have."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from textwrap import dedent

import pytest
from conftest import Repo

from agent_diff_guard.engine import DirSource, MemorySource, scan
from agent_diff_guard.models import AuditReport, Severity

BARE = '[project]\nname = "demo"\nversion = "0"\ndependencies = []\n'


def _scan(repo: Repo, new: Mapping[str, str | bytes], pre: Mapping[str, str | bytes]) -> AuditReport:
    """Scan the diff that adds `new`, reading files from memory and from disk: both must agree."""
    repo.write({".gitattributes": "* -text\n", **pre})
    repo.commit()
    repo.write(new)
    diff = repo.diff()
    from_disk = scan(diff, DirSource(repo.root))
    texts = {p: DirSource(repo.root).read(p) or "" for p in repo.files_on_disk()}
    assert scan(diff, MemorySource(texts)).model_dump() == from_disk.model_dump()
    return from_disk


def undeclared(report: AuditReport) -> dict[str, Severity]:
    return {f.message.split("`")[1]: f.severity for f in report.findings if f.rule_id.value == "ADG003"}


@pytest.mark.parametrize(
    ("manifest", "text"),
    [
        ("setup.py", 'from setuptools import setup\nsetup(name="x", install_requires=["redis>=5", "PyYAML"])\n'),
        ("setup.py", 'from setuptools import setup\nREQS = ["redis", "pyyaml"]\nsetup(install_requires=REQS)\n'),
        ("setup.cfg", "[options]\ninstall_requires =\n    redis>=5\n    PyYAML; python_version > '3.8'\n"),
        ("Pipfile", '[packages]\nredis = "*"\npyyaml = "*"\n'),
        ("environment.yml", "name: x\ndependencies:\n  - conda-forge::redis=5\n  - pip:\n    - PyYAML\n"),
        ("requirements.in", "redis\npyyaml\n"),
        ("requirements/extras/cache.txt", "redis\npyyaml\n"),
        ("requirements.txt", "git+https://github.com/redis/redis.git@v5\n-e git+ssh://git@host/yaml/pyyaml.git\n"),
        ("pyproject.toml", '[tool.poetry]\nname = "x"\n[tool.poetry.dev-dependencies]\nredis = "*"\npyyaml = "*"\n'),
        ("pyproject.toml", '[project]\nname = "x"\n[tool.uv]\ndev-dependencies = ["redis", "pyyaml"]\n'),
        ("pyproject.toml", '[project]\nname = "x"\n[tool.hatch.envs.t]\nextra-dependencies = ["redis", "pyyaml"]\n'),
        ("pyproject.toml", '[project]\nname = "x"\n[tool.pdm.dev-dependencies]\nt = ["redis", "pyyaml"]\n'),
    ],
)
def test_every_common_manifest_is_read(repo: Repo, manifest: str, text: str) -> None:
    pre = {"pyproject.toml": "[tool.ruff]\nline-length = 100\n", manifest: text}
    report = _scan(repo, {"app.py": "import redis\nimport yaml\nimport reportlab_charts_pro\n"}, pre)
    assert undeclared(report) == {"reportlab_charts_pro": Severity.HIGH}


def test_utf16_requirements_written_by_powershell(repo: Repo) -> None:
    pre = {"requirements.txt": "redis==5.0\r\nPyYAML==6.0\r\n".encode("utf-16")}
    report = _scan(repo, {"app.py": "import redis\nimport yaml\nimport nope_pkg\n"}, pre)
    assert undeclared(report) == {"nope_pkg": Severity.HIGH}


def test_a_monorepo_package_sees_its_own_manifest_and_the_root_one(repo: Repo) -> None:
    pre = {
        "pyproject.toml": '[project]\nname = "ws"\nversion = "0"\ndependencies = ["rich"]\n',
        "backend/requirements.txt": "fastapi\n",
        "backend/app/db.py": "",
        "other/requirements.txt": "flask\n",
    }
    main = "import fastapi\nimport rich\nfrom app.db import x\nimport flask\n"
    assert undeclared(_scan(repo, {"backend/app/main.py": main}, pre)) == {"flask": Severity.HIGH}


def test_nearest_manifest_is_enough_without_one_at_the_root(repo: Repo) -> None:
    pre = {"services/api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["httpx"]\n'}
    report = _scan(repo, {"services/api/api/main.py": "import httpx\nimport httpx_auth_magic\n"}, pre)
    assert undeclared(report) == {"httpx_auth_magic": Severity.HIGH}


@pytest.mark.parametrize(
    ("manifest", "text"),
    [
        ("pyproject.toml", '[project]\nname = "x"\ndynamic = ["dependencies"]\n'),
        ("pyproject.toml", "[tool.black]\nline-length = 100\n"),
        ("setup.py", "from setuptools import setup\nsetup(install_requires=read_deps('deps.txt'))\n"),
        ("setup.py", "from setuptools import setup\nsetup(**load_config())\n"),
    ],
)
def test_unknown_dependencies_mean_no_guess(repo: Repo, manifest: str, text: str) -> None:
    assert _scan(repo, {"app.py": "import redis\nimport nope_pkg\n"}, {manifest: text}).findings == []


def test_dynamic_dependencies_from_a_file_are_read(repo: Repo) -> None:
    pre = {
        "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n'
        '[tool.setuptools.dynamic]\ndependencies = { file = ["deps/base.txt"] }\n',
        "deps/base.txt": "redis\n",
    }
    report = _scan(repo, {"app.py": "import redis\nimport nope_pkg\n"}, pre)
    assert undeclared(report) == {"nope_pkg": Severity.HIGH}


def test_a_dynamic_path_outside_the_repository_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "outside.txt").write_text("nope_pkg\n")
    repo = Repo(tmp_path / "repo")
    pre = {
        "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n'
        '[tool.setuptools.dynamic]\ndependencies = { file = ["../outside.txt"] }\n',
        "setup.py": 'from setuptools import setup\nsetup(install_requires=["redis"])\n',
    }
    assert undeclared(_scan(repo, {"app.py": "import nope_pkg\n"}, pre)) == {"nope_pkg": Severity.HIGH}


def test_broken_pyproject_is_reported_and_the_other_rules_still_run(repo: Repo) -> None:
    new = {"pyproject.toml": "[project\n", "app.py": "import nope_pkg\ntry:\n    x()\nexcept:\n    pass\n"}
    report = _scan(repo, new, {"README.md": ""})
    assert [f.rule_id.value for f in report.findings] == ["ADG001"]
    assert [p.path for p in report.parse_issues] == ["pyproject.toml"]
    assert "invalid TOML" in report.parse_issues[0].message


def test_real_but_undeclared_packages_are_told_apart_from_unknown_ones(repo: Repo) -> None:
    code = "import pandas\nimport pandas_ai_magic\n\ndef f():\n    import polars\n    return polars\n"
    report = _scan(repo, {"app.py": code, "tests/test_app.py": "import pytest\n"}, {"pyproject.toml": BARE})
    assert undeclared(report) == {
        "pandas": Severity.HIGH,  # breaks `import app` on a clean install
        "pandas_ai_magic": Severity.HIGH,
        "polars": Severity.MEDIUM,  # lazy
        "pytest": Severity.LOW,  # test code: often installed by the CI job itself
    }
    messages = {f.message.split("`")[1]: f.message for f in report.findings}
    assert "is a real package" in messages["pandas"]
    assert "hallucinated" in messages["pandas_ai_magic"]


def test_a_transitive_dependency_from_the_lockfile_is_low(repo: Repo) -> None:
    lock = 'version = 1\n[[package]]\nname = "anyio"\nversion = "4"\n[[package]]\nname = "sniffio"\nversion = "1"\n'
    report = _scan(repo, {"app.py": "import sniffio\nimport nope_pkg\n"}, {"pyproject.toml": BARE, "uv.lock": lock})
    assert undeclared(report) == {"sniffio": Severity.LOW, "nope_pkg": Severity.HIGH}


def test_optional_and_platform_imports(repo: Repo) -> None:
    code = dedent(
        """
        import contextlib
        import sys
        import typing as t

        import pytest

        pytest.importorskip("optional_a")
        import optional_a

        if t.TYPE_CHECKING:
            import optional_b

        with contextlib.suppress(ImportError):
            import optional_c

        try:
            import optional_d
        except Exception:
            optional_d = None

        try:
            from urllib.parse import urlparse
        except ImportError:
            from urlparse import urlparse

        if sys.platform == "win32":
            import win32api

        try:
            import json_turbo_pro
        except ValueError:
            pass
        """
    )
    pre = {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["pytest"]\n'}
    assert undeclared(_scan(repo, {"app.py": code}, pre)) == {
        "win32api": Severity.MEDIUM,
        "json_turbo_pro": Severity.HIGH,
    }


def test_namespace_packages_and_renamed_distributions(repo: Repo) -> None:
    pre = {
        "pyproject.toml": '[project]\nname = "x"\ndependencies = ["opentelemetry-sdk", "python-slugify", "pyserial", '
        '"beautifulsoup4", "fastapi", "azure-storage-blob", "pytest-asyncio"]\n',
        "company/billing/core/models.py": "",
    }
    code = (
        "import opentelemetry.trace\nimport slugify\nimport serial\nimport bs4\nimport starlette\n"
        "import azure.storage.blob\nimport pytest\nimport company.billing.core.models\nimport distutils\n"
    )
    assert undeclared(_scan(repo, {"app.py": code}, pre)) == {}


def test_a_plugin_tree_whose_first_python_files_lie_deep_is_first_party(repo: Repo) -> None:
    plugin = "plugins/paid/stores/chroma/demo_chroma/__init__.py"
    pre = {"pyproject.toml": BARE, plugin: "", "data/a/b/readme.txt": ""}
    code = "from plugins.paid.stores.chroma.demo_chroma import Chroma\nimport data\n"
    # a directory without Python is still not a module
    assert undeclared(_scan(repo, {"tests/test_chroma.py": code}, pre)) == {"data": Severity.HIGH}


def test_distributions_whose_module_has_another_name(repo: Repo) -> None:
    dists = ["openai-agents[litellm]>=0.19", "django-filter", "nvidia-ml-py", "zxing-cpp~=3.1", "toolz>=0.12"]
    pre = {"pyproject.toml": f'[project]\nname = "x"\ndependencies = {json.dumps(dists)}\n'}
    code = "import agents\nimport django_filters\nimport pynvml\nimport zxingcpp\nimport zxing_turbo\nimport tlz\n"
    assert undeclared(_scan(repo, {"app.py": code}, pre)) == {"zxing_turbo": Severity.HIGH}


def test_sample_apps_under_the_tests_are_first_party_for_tests_only(repo: Repo) -> None:
    pre = {"pyproject.toml": BARE, "tests/apps/cliapp/__init__.py": ""}
    new = {"tests/test_cli.py": "def test_cli(apps):\n    from cliapp import app\n"}
    assert undeclared(_scan(repo, new, pre)) == {}
    repo.commit()
    assert undeclared(_scan(repo, {"main.py": "from cliapp import app\n"}, {})) == {"cliapp": Severity.HIGH}


def test_modules_on_the_pythonpath_of_pytest(repo: Repo) -> None:
    pre = {
        "pyproject.toml": BARE + '[tool.pytest.ini_options]\npythonpath = [".github/", "../outside"]\n',
        ".github/release_helper.py": "",
    }
    code = "from release_helper import tag\n"
    report = _scan(repo, {"tests/test_release.py": code, "app.py": code}, pre)
    assert [f.location.path for f in report.findings if f.rule_id.value == "ADG003"] == ["app.py"]


def test_a_script_that_lists_its_own_dependencies(repo: Repo) -> None:
    head = '# /// script\n# requires-python = ">=3.11"\n# dependencies = [\n#     "pint-pandas",\n# ]\n# ///\n'
    code = "import pint_pandas\nimport nope_pkg\n"
    report = _scan(repo, {"job.py": head + code}, {})  # no manifest at all: the block is the manifest
    assert undeclared(report) == {"nope_pkg": Severity.HIGH}
    repo.commit()
    broken = head.replace('"pint-pandas",', "pint")
    assert undeclared(_scan(repo, {"job.py": broken + code + "x = 1\n"}, {})) == {}


DEEP = "[" * 3000 + "]" * 3000


@pytest.mark.parametrize(
    ("name", "text", "reported"),
    [
        ("pyproject.toml", f"[tool.x]\na = {DEEP}\n", True),
        ("pyproject.toml", "[tool." + ".".join(["x"] * 980) + "]\na = 1\n", False),  # newer Pythons refuse 1000
        ("pyproject.toml", f"[tool.x]\na = {'1' * 5000}\n", True),  # int() refuses it
        ("Pipfile", f"a = {DEEP}\n", True),
        ("uv.lock", f"a = {DEEP}\n", False),  # a lockfile only softens findings
        ("setup.py", "x = " + " + ".join(["a"] * 50_000) + "\n", False),
        ("setup.py", "x" + ".y" * 3000 + "()\n", False),
    ],
    ids=["array", "tables", "number", "Pipfile", "lock", "setup.py sum", "setup.py attributes"],
)
def test_a_manifest_that_cannot_be_read_does_not_hide_python_files(
    repo: Repo, name: str, text: str, reported: bool
) -> None:
    swallow = "try:\n    x()\nexcept:\n    pass\n"
    report = _scan(repo, {"app.py": swallow, "sub/b.py": swallow}, {name: text})  # not in the diff
    assert [(f.rule_id.value, f.location.path) for f in report.findings] == [
        ("ADG001", "app.py"),
        ("ADG001", "sub/b.py"),
    ]
    assert report.files_scanned == ["app.py", "sub/b.py"] and report.gate == "fail"
    assert [p.path for p in report.parse_issues] == ([name] if reported else [])


def test_a_vendored_copy_of_another_project_is_not_held_to_this_manifest(repo: Repo) -> None:
    # pip's copy of urllib3 has an optional module for pyOpenSSL, which pip must not declare
    code = "import OpenSSL.SSL\nimport made_up_package\n"
    new = {"src/pip/_vendor/urllib3/contrib/pyopenssl.py": code, "third_party/x/y.py": code, "shop/vendor/api.py": code}
    report = _scan(repo, new, {"pyproject.toml": BARE})
    assert {f.location.path for f in report.findings} == {"shop/vendor/api.py"}
    assert undeclared(report) == {"OpenSSL": Severity.HIGH, "made_up_package": Severity.HIGH}
