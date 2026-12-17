"""Each rule on real `git diff` output: positives, the false-positive guards from the spec, the
diff-scope promise, and documented limits of the pass-1 logic."""

from __future__ import annotations

from textwrap import dedent

from conftest import Repo, ScanChange, hits

from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.models import Severity


def src(text: str) -> str:
    return dedent(text).lstrip("\n")


def test_adg001_broad_silent_handlers_only(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "app.py": src("""
        import contextlib
        import logging
        from contextlib import suppress as quiet

        def a(x):
            try:
                x()
            except:
                pass

        def b(x):
            try:
                x()
            except (ValueError, Exception):
                ...

        def c(x):
            with quiet(Exception):
                x()

        def ok(x):
            try:
                x()
            except KeyError:
                pass
            try:
                x()
            except Exception:
                logging.exception("x failed")
            try:
                x()
            except Exception:
                raise
            with contextlib.suppress(FileNotFoundError):
                x()
    """)
        }
    )
    assert hits(report) == [("ADG001", 8), ("ADG001", 14), ("ADG001", 18)]
    assert report.findings[0].severity == Severity.HIGH  # bare except also eats KeyboardInterrupt


def test_adg001_handler_with_an_assignment_is_not_silent(scan_change: ScanChange) -> None:
    # Documents the spec boundary: `except Exception: x = 1` assigns, so it is not reported.
    report = scan_change({"app.py": "def f(g):\n    try:\n        g()\n    except Exception:\n        ok = False\n"})
    assert hits(report) == []


def test_adg002_blocking_calls_in_coroutine_only(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "svc.py": src("""
        import asyncio
        import time
        from pathlib import Path
        from subprocess import run as sh

        import requests as rq

        async def handler(url):
            rq.post(url, timeout=3)
            sh(["ls"])
            Path("x").read_text()
            time.sleep(0)
            await asyncio.to_thread(rq.get, url)
            await asyncio.sleep(1)

            def nested():
                time.sleep(1)

            return nested

        def sync_is_fine(url):
            time.sleep(1)
            return rq.get(url, timeout=3)
    """)
        }
    )
    assert hits(report) == [("ADG002", 9), ("ADG002", 10), ("ADG002", 11), ("ADG002", 12)]
    by_line = {f.location.start_line: f.severity for f in report.findings}
    assert by_line[11] == Severity.MEDIUM  # file I/O
    assert by_line[12] == Severity.LOW  # time.sleep(0) only yields


def test_adg002_does_not_follow_helper_calls(scan_change: ScanChange) -> None:
    # Pass-1 limit: the spec's depth-3 call graph is not built, so a blocking helper is missed.
    report = scan_change(
        {
            "svc.py": src("""
        import time

        def helper():
            time.sleep(1)

        async def handler():
            helper()
    """)
        }
    )
    assert hits(report) == []


def test_adg003_resolves_against_manifests_and_layout(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "src/pkg/__init__.py": "",
            "src/pkg/mod.py": src("""
                import json
                import yaml
                import sqlalchemy.orm
                import totally_made_up_sdk
                from pkg import helpers
                from . import helpers as h2
                from typing import TYPE_CHECKING

                try:
                    import orjson
                except ImportError:
                    orjson = None

                if TYPE_CHECKING:
                    import boto3_stubs_only
            """),
            "src/pkg/helpers.py": "",
        }
    )
    assert hits(report) == [("ADG003", 4)]


def test_adg003_sibling_module_is_first_party(scan_change: ScanChange) -> None:
    # Found by running adg on its own branch: tests import `conftest`, which pytest puts on sys.path.
    report = scan_change(
        {"tests/conftest.py": "X = 1\n", "tests/test_a.py": "from conftest import X\nimport nope_pkg\n"}
    )
    assert hits(report) == [("ADG003", 2)]


def test_adg003_dependency_added_in_same_diff_counts(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "pyproject.toml": '[project]\nname = "d"\nversion = "0"\ndependencies = ["tenacity>=8"]\n',
            "job.py": "import tenacity\n",
        }
    )
    assert hits(report) == []


def test_adg003_without_any_manifest_is_silent(repo: Repo) -> None:
    repo.commit()
    repo.write({"job.py": "import some_unknown_package\n"})
    assert scan(repo.diff(), MemorySource(repo.files())).findings == []


def test_adg004_string_built_sql(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "db.py": src("""
        from sqlalchemy import text

        TABLE = "users"

        def find(cur, name, order):
            cur.execute(f"SELECT * FROM {TABLE} WHERE name = ?", (name,))
            cur.execute("SELECT * FROM t WHERE a = '%s'" % name)
            q = "SELECT * FROM t ORDER BY " + order
            cur.execute(q)
            cur.execute("SELECT * FROM t WHERE a = '{}'".format(name))
            stmt = text(f"SELECT * FROM {TABLE} WHERE id = :id")
            cur.execute(f"SELECT 1 FROM {name}")
    """)
        }
    )
    assert hits(report) == [("ADG004", 7), ("ADG004", 9), ("ADG004", 10), ("ADG004", 12)]


def test_adg004_augmented_assignment_is_missed(scan_change: ScanChange) -> None:
    # Pass-1 limit: only `name = ...` is followed; `q += user` is not.
    report = scan_change(
        {
            "db.py": src("""
        def find(cur, user):
            q = "SELECT * FROM t WHERE a = "
            q += user
            cur.execute(q)
    """)
        }
    )
    assert hits(report) == []


def test_adg006_secrets_redacted_and_placeholders_ignored(scan_change: ScanChange) -> None:
    secret = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0Fg"
    report = scan_change(
        {
            "settings.py": src(f"""
        import os

        WEBHOOK_SECRET = "{secret}"
        API_KEY = os.getenv("API_KEY", "{secret[::-1]}")
        TOKEN_URL = "https://auth.example.com/oauth2/token/abcdefXYZ123"
        DEFAULT_TOKEN = "your-token-here-replace-me-please"
        GIT_SHA = "4f2a9c1e7b3d8f6a0e5c2b9d7f1a3e8c"
        PASSWORD = "short"
    """)
        }
    )
    assert hits(report) == [("ADG006", 3), ("ADG006", 4)]
    dumped = report.model_dump_json()
    assert secret not in dumped and secret[::-1] not in dumped
    assert f"<REDACTED len={len(secret)}>" in dumped


def test_adg010_unsafe_loaders(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "load.py": src("""
        import ast
        import pickle
        import yaml
        from yaml import CSafeLoader, Loader

        def f(blob, text, expr):
            pickle.loads(blob)
            yaml.load(text, Loader=Loader)
            yaml.load(text)
            eval(expr)
            yaml.load(text, Loader=CSafeLoader)
            yaml.safe_load(text)
            ast.literal_eval(expr)
            eval("1 + 1")
    """)
        }
    )
    assert hits(report) == [("ADG010", 7), ("ADG010", 8), ("ADG010", 9), ("ADG010", 10)]


def test_only_lines_the_diff_touches_are_reported(scan_change: ScanChange) -> None:
    pre = {"legacy.py": "import pickle\n\ndef old(b):\n    return pickle.loads(b)\n"}
    post = {"legacy.py": pre["legacy.py"] + "\n\ndef new(b):\n    return pickle.loads(b)\n"}
    report = scan_change(post, pre)
    assert hits(report) == [("ADG010", 8)]


def test_syntax_error_is_a_parse_issue_and_other_files_still_scan(scan_change: ScanChange) -> None:
    report = scan_change({"broken.py": "def f(:\n", "ok.py": "import pickle\npickle.loads(b'')\n"})
    assert [p.path for p in report.parse_issues] == ["broken.py"]
    assert hits(report) == [("ADG010", 2)]
    # tree-sitter recovery skips line 1 and checks the rest, so the broken file counts as scanned
    assert report.files_scanned == ["broken.py", "ok.py"]


def test_columns_are_code_points_not_bytes(scan_change: ScanChange) -> None:
    report = scan_change({"m.py": 'import pickle\nx = "é"; pickle.loads(b"")\n'})
    assert report.findings[0].location.start_column == 10  # bytes would say 11: "é" is 2 bytes
