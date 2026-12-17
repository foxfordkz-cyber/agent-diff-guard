from __future__ import annotations

import pytest

from tests.helpers import CheckCode, ScanCode

REQUIREMENTS = "requests==2.32.0\n-r requirements/base.txt\n"
BASE_REQUIREMENTS = "PyYAML>=6\nscikit-learn\n"

POSITIVE = {
    "unknown_top_level": """
        import fastjsonx  # hit
    """,
    "unknown_from_import": """
        from langchain_magic.tools import Agent  # hit
    """,
    "one_of_many_missing": """
        import os, requests, quantum_cache  # hit
    """,
}

NEGATIVE = {
    "stdlib_and_declared": """
        import json
        import requests
        from sqlalchemy import text
    """,
    "import_alias_table": """
        import yaml
        from google import generativeai
    """,
    "first_party": """
        from app import models
        from demo_app import settings
    """,
    "optional_import": """
        try:
            import ujson as json
        except ImportError:
            import json
    """,
    "type_checking_only": """
        from typing import TYPE_CHECKING

        if TYPE_CHECKING:
            from mypy_boto3_s3 import S3Client
    """,
    "relative_import": """
        from . import helpers
        from .models import User
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_undeclared_imports(check: CheckCode, code: str) -> None:
    check(code, "ADG003")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_provided_imports(check: CheckCode, code: str) -> None:
    check(code, "ADG003", extra_files={"app/models.py": "", "app/__init__.py": ""})


def test_reads_requirements_and_includes(check: CheckCode) -> None:
    code = """
        import requests
        import yaml
        import sklearn
        import pandas  # hit
    """
    check(
        code,
        "ADG003",
        manifest=None,
        extra_files={
            "requirements.txt": REQUIREMENTS,
            "requirements/base.txt": BASE_REQUIREMENTS,
        },
    )


def test_dependency_added_in_same_diff_counts(check: CheckCode) -> None:
    manifest = '[project]\nname = "svc"\ndependencies = ["tenacity>=8"]\n'
    check("import tenacity\n", "ADG003", manifest=manifest)


def test_disabled_without_manifest(scan_code: ScanCode) -> None:
    assert scan_code("import totally_made_up\n", "ADG003", manifest=None) == []
