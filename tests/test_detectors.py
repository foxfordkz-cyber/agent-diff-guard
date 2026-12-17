"""Each rule on real `git diff` output: positives, the false-positive guards from the spec, the
diff-scope promise, and documented limits. A limit that a later version should fix is written as
the correct expectation and marked `xfail(strict=True)`, so fixing it fails the test until the
marker is removed."""

from __future__ import annotations

from textwrap import dedent

import pytest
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
            sh(["ls"], timeout=5)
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


def test_adg005_request_input_reaches_an_http_client(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "proxy.py": src("""
        import httpx
        import requests
        from fastapi import FastAPI, Request
        from flask import Flask, request
        from pydantic import HttpUrl

        api = FastAPI()
        web = Flask(__name__)
        client = httpx.Client()

        @api.post("/fetch")
        def fetch(url: HttpUrl) -> str:
            return client.get(str(url), follow_redirects=True).text

        @api.post("/proxy")
        async def proxy(req: Request) -> int:
            body = await req.json()
            target = f"{body['scheme']}://{body['host']}/status"
            return httpx.get(target).status_code

        @web.get("/img")
        def img() -> bytes:
            parts = [request.args["host"], "logo.png"]
            return requests.get("/".join(parts), timeout=5).content
    """)
        }
    )
    found = [f for f in report.findings if f.rule_id.value == "ADG005"]
    assert sorted((f.location.start_line, f.severity) for f in found) == [
        (13, Severity.HIGH),  # HttpUrl is a format check, not an allowlist
        (19, Severity.HIGH),
        (24, Severity.HIGH),
    ]
    first = min(found, key=lambda f: f.location.start_line)
    assert "Redirects are enabled" in first.message
    assert "full-read" in first.message


def test_adg005_pinned_hosts_allowlists_and_non_inputs_are_not_reported(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "fetch.py": src("""
        from urllib.parse import urlsplit

        import httpx
        import requests
        from fastapi import Depends, FastAPI

        app = FastAPI()
        ALLOWED_HOSTS = {"images.example.com", "cdn.example.com"}
        API = "https://api.example.com"
        internal = httpx.Client(base_url=API)

        def settings_url() -> str:
            return "https://config.example.com"

        @app.get("/a")
        def a(url: str) -> bytes:
            if urlsplit(url).hostname not in ALLOWED_HOSTS:
                raise ValueError("host not allowed")
            return requests.get(url, timeout=5).content

        @app.get("/b")
        def b(item_id: str, page: int) -> object:
            internal.get(f"/items/{item_id}")
            requests.get(f"{API}/items/{item_id}?page={page}", timeout=5)
            return requests.get(f"https://api.example.com/v2/{item_id}", timeout=5).json()

        @app.get("/c")
        def c(cfg: str = Depends(settings_url)) -> int:
            return requests.get(cfg, timeout=5).status_code

        @app.get("/d")
        def d(url: str) -> int:
            host = urlsplit(url).hostname
            if host in ALLOWED_HOSTS:
                return requests.get(url, timeout=5).status_code
            return 0

        def not_a_handler(url: str) -> int:
            return requests.get(url, timeout=5).status_code
    """)
        }
    )
    assert [f for f in report.findings if f.rule_id.value == "ADG005"] == []


@pytest.mark.xfail(strict=True, reason="intra-procedural: a URL stored by one handler and used by another is missed")
def test_adg005_url_stored_in_module_state_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "hooks.py": src("""
        import requests
        from fastapi import FastAPI

        app = FastAPI()
        TARGETS: dict[str, str] = {}

        @app.post("/hooks/{name}")
        def register(name: str, url: str) -> None:
            TARGETS[name] = url

        @app.post("/hooks/{name}/ping")
        def ping(name: str) -> int:
            return requests.get(TARGETS[name], timeout=5).status_code
    """)
        }
    )
    assert [f.location.start_line for f in report.findings if f.rule_id.value == "ADG005"] == [13]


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


def test_adg007_queries_that_depend_on_the_loop_item(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "shop/models.py": "",
            "shop/export.py": src("""
        from sqlalchemy import select
        from sqlalchemy.ext.asyncio import AsyncSession

        from shop.models import Customer, Order

        def rows(order_ids):
            out = []
            for order in Order.objects.filter(id__in=order_ids):
                cid = order.customer_id
                customer = Customer.objects.get(pk=cid)
                lines = order.lineitem_set.count()
                for tag in Customer.objects.filter(pk=cid).values_list("tag", flat=True):
                    out.append((customer, lines, tag))
            return out

        def counts(ids):
            return {i: Order.objects.filter(customer_id=i).count() for i in ids}

        async def totals(session: AsyncSession, ids):
            return [await session.scalar(select(Order.total).where(Order.id == i)) for i in ids]
    """),
        }
    )
    assert hits(report) == [("ADG007", 10), ("ADG007", 11), ("ADG007", 12), ("ADG007", 17), ("ADG007", 20)]
    assert {f.severity for f in report.findings} == {Severity.MEDIUM}


def test_adg007_batched_invariant_and_literal_loops_are_not_reported(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "shop/models.py": "",
            "shop/report.py": src("""
        from itertools import batched

        from sqlalchemy import select
        from sqlalchemy.orm import Session

        from shop.models import Order

        def report(session: Session, ids):
            for chunk in batched(ids, 500):
                session.scalars(select(Order).where(Order.id.in_(chunk))).all()
                Order.objects.filter(id__in=chunk).update(seen=True)
            for status in ("new", "paid", "shipped"):
                session.scalar(select(Order).where(Order.status == status))
            for _ in range(3):
                Order.objects.count()
            for order in session.scalars(select(Order)):
                order.total = sum(item.price for item in order.items)
    """),
        }
    )
    assert hits(report) == []


def test_adg007_unbounded_all_in_a_route_is_high(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "shop/models.py": "",
            "shop/views.py": src("""
        from fastapi import FastAPI

        from shop.models import Customer, Order

        app = FastAPI()

        @app.get("/orders")
        def orders():
            return [Customer.objects.get(pk=o.customer_id) for o in Order.objects.all()]
    """),
        }
    )
    assert [(f.rule_id.value, f.location.start_line, f.severity) for f in report.findings] == [
        ("ADG007", 9, Severity.HIGH)
    ]


@pytest.mark.xfail(strict=True, reason="lazy relationship loads need model introspection (spec: deferred to v2)")
def test_adg007_lazy_relationship_access_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "shop/models.py": "",
            "shop/names.py": src("""
        from shop.models import Order

        def names():
            return [o.customer.name for o in Order.objects.all()]
    """),
        }
    )
    assert hits(report) == [("ADG007", 4)]


def test_adg008_calls_that_can_wait_forever(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "sync.py": src("""
        import subprocess
        import urllib.request

        import httpx
        import psycopg2
        import requests

        session = requests.Session()

        def sync(url, payload):
            requests.post(url, json=payload)
            session.get(url)
            with httpx.Client(timeout=None) as client:
                client.get(url)
            urllib.request.urlopen(url)
            subprocess.run(["rsync", "-a", "a/", "b/"], check=True)
            return psycopg2.connect(host="db", dbname="app")
    """)
        }
    )
    found = [(f.location.start_line, f.severity) for f in report.findings if f.rule_id.value == "ADG008"]
    assert sorted(found) == [(line, Severity.MEDIUM) for line in (11, 12, 13, 15, 16, 17)]


def test_adg008_bounded_calls_and_untouched_code_are_not_reported(scan_change: ScanChange) -> None:
    legacy = src("""
        import requests

        def legacy(url):
            return requests.get(url)
    """)
    report = scan_change(
        {
            "sync.py": legacy
            + src("""
        import subprocess
        import time
        import urllib.request

        import httpx
        import psycopg2
        from tenacity import retry, stop_after_attempt

        @retry(stop=stop_after_attempt(5))
        def sync(url, dsn, **kwargs):
            requests.get(url, timeout=(3, 10))
            requests.get(url, **kwargs)
            httpx.get(url)
            urllib.request.urlopen(url, None, 10)
            subprocess.run(["ls"], timeout=30)
            psycopg2.connect(dsn)
            return psycopg2.connect("dbname=app connect_timeout=5")

        def poll(url):
            attempts = 0
            while True:
                attempts += 1
                if attempts > 5:
                    return None
                try:
                    return requests.get(url, timeout=5)
                except requests.RequestException:
                    continue

        def wait_ready(url):
            deadline = time.monotonic() + 30
            while True:
                try:
                    if requests.get(url, timeout=2).ok:
                        return True
                except requests.RequestException:
                    pass
                if time.monotonic() > deadline:
                    return False
    """)
        },
        pre={"sync.py": legacy},
    )
    assert [f for f in report.findings if f.rule_id.value == "ADG008"] == []


def test_adg008_retries_without_a_stop_condition(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "retry.py": src("""
        import backoff
        import requests
        import tenacity
        from tenacity import retry, stop_never

        @retry
        def a(url):
            return requests.get(url, timeout=5)

        @retry(wait=tenacity.wait_fixed(1))
        def b(url):
            return requests.get(url, timeout=5)

        @backoff.on_exception(backoff.expo, requests.RequestException)
        def c(url):
            return requests.get(url, timeout=5)

        def d(url):
            for attempt in tenacity.Retrying(stop=stop_never):
                with attempt:
                    return requests.get(url, timeout=5)

        def e(url):
            while True:
                try:
                    return requests.get(url, timeout=5)
                except requests.RequestException:
                    continue
    """)
        }
    )
    found = [(f.location.start_line, f.severity) for f in report.findings if f.rule_id.value == "ADG008"]
    assert sorted(found) == [(line, Severity.HIGH) for line in (6, 10, 14, 19, 24)]


def test_adg008_a_removed_timeout_is_reported_even_with_a_library_default(scan_change: ScanChange) -> None:
    before = src("""
        import subprocess

        import httpx

        def fetch(url):
            return httpx.get(url, timeout=5)

        def backup():
            subprocess.run(["pg_dump", "app"], check=True, timeout=600)
    """)
    report = scan_change(
        {"jobs.py": before.replace(", timeout=5", "").replace(", timeout=600", "")},
        pre={"jobs.py": before},
    )
    found = [(f.location.start_line, f.severity) for f in report.findings if f.rule_id.value == "ADG008"]
    assert found == [(6, Severity.MEDIUM), (9, Severity.MEDIUM)]
    assert "removes the explicit `timeout=`" in report.findings[0].message


@pytest.mark.xfail(strict=True, reason="values are not followed into parameters: `timeout=timeout` looks bounded")
def test_adg008_timeout_parameter_defaulting_to_none_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "fetch.py": src("""
        import requests

        def fetch(url, timeout=None):
            return requests.get(url, timeout=timeout)
    """)
        }
    )
    assert [f.location.start_line for f in report.findings if f.rule_id.value == "ADG008"] == [4]


def test_adg009_mutable_defaults(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "util.py": src("""
        from collections import defaultdict, deque
        from dataclasses import dataclass, field

        def add(item, acc=[]):
            acc.append(item)
            return acc

        def lookup(key, *, cache={}, seen=set(), q=deque()):
            return cache.get(key)

        def fine(a=None, b=(), c=frozenset(), d="x", e=0):
            return a, b, c, d, e

        @dataclass
        class Bag:
            items: list[str] = field(default_factory=list)
    """)
        }
    )
    assert hits(report) == [("ADG009", 4), ("ADG009", 8)]  # one finding per rule and line
    by_line = {f.location.start_line: f.severity for f in report.findings}
    assert by_line == {4: Severity.HIGH, 8: Severity.MEDIUM}  # `acc` is mutated and returned


def test_adg009_default_on_an_unchanged_signature_is_out_of_scope(scan_change: ScanChange) -> None:
    pre = {"util.py": "def f(key, cache={}):\n    return cache.get(key)\n"}
    post = {"util.py": "def f(key, cache={}):\n    value = cache.get(key)\n    return value\n"}
    assert hits(scan_change(post, pre)) == []


def test_adg009_request_handlers_writing_module_state(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "api.py": src("""
        from contextvars import ContextVar

        from fastapi import Depends, FastAPI, Query
        from flask import Flask

        app = FastAPI()
        web = Flask(__name__)
        RECENT = []
        current_user = None
        request_user: ContextVar[str] = ContextVar("request_user")

        def get_user(token: str = Query()):
            global current_user
            current_user = token
            request_user.set(token)
            return token

        @app.get("/items")
        def items(q: str = Query(), user=Depends(get_user)):
            RECENT.append(q)
            local = []
            local.append(q)
            return local

        @web.route("/search")
        def search():
            RECENT[0] = "x"
            return "ok"

        def not_a_handler(q):
            RECENT.append(q)
    """)
        }
    )
    assert hits(report) == [("ADG009", 14), ("ADG009", 20), ("ADG009", 27)]


@pytest.mark.xfail(strict=True, reason="no call graph: a helper called from the handler is not followed")
def test_adg009_write_through_a_helper_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "api.py": src("""
        from fastapi import FastAPI

        app = FastAPI()
        SEEN = {}

        def remember(key, value):
            SEEN[key] = value

        @app.get("/items/{key}")
        def item(key: str):
            remember(key, key)
            return key
    """)
        }
    )
    assert hits(report) == [("ADG009", 11)]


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


def test_adg011_shadowing_stubs_and_unreachable_code(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "billing.py": src("""
        import logging
        import sys

        def refund(order, amount):
            return order.charge(-amount)

        def refund(order, amount):
            pass

        def total(items) -> float:
            \"\"\"Sum of the line items.\"\"\"

        class Gateway:
            def charge(self, amount):
                return amount

        class TestGateway(Gateway):
            def charge(self, amount):
                raise NotImplementedError

        def close(conn):
            conn.close()
            return
            logging.info("closed")

        def main():
            sys.exit(0)
            cleanup = True

        def debug():
            if False:
                print("x")
    """)
        }
    )
    assert sorted((f.location.start_line, f.severity) for f in report.findings) == [
        (7, Severity.HIGH),  # a stub replaces a real definition
        (10, Severity.MEDIUM),  # `-> float` with an empty body returns None
        (18, Severity.MEDIUM),  # overrides Gateway.charge with NotImplementedError
        (24, Severity.MEDIUM),  # dead call
        (28, Severity.LOW),  # dead assignment
        (32, Severity.MEDIUM),
    ]


def test_adg011_declarations_and_alternatives_are_not_reported(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "decl.py": src("""
        import abc
        from functools import singledispatch
        from typing import Optional, Protocol, TypeVar, overload

        T = TypeVar("T")

        class Store(Protocol[T]):
            def get(self, key: str) -> T: ...

        class Base(abc.ABC):
            @abc.abstractmethod
            def run(self) -> int: ...

        class Box:
            @property
            def size(self) -> int:
                return 1

            @size.setter
            def size(self, value: int) -> None:
                pass

        @overload
        def norm(v: str) -> str: ...
        @overload
        def norm(v: bytes) -> bytes: ...
        def norm(v):
            return v.strip()

        @singledispatch
        def show(v) -> str:
            return str(v)

        @show.register
        def show(v: int) -> str:
            return hex(v)

        try:
            from fast import parse
        except ImportError:
            def parse(text):
                return text

        if sys.platform == "win32":
            def sep() -> str:
                return "\\\\"
        else:
            def sep() -> str:
                return "/"

        def hook() -> None:
            pass

        def maybe() -> Optional[int]:
            ...

        def nothing():
            return
            yield
    """)
        }
    )
    assert [f for f in report.findings if f.rule_id.value == "ADG011"] == []


@pytest.mark.xfail(strict=True, reason="no control-flow graph: an if/else whose branches both return is not followed")
def test_adg011_code_after_an_exhaustive_if_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "flow.py": src("""
        def sign(x):
            if x < 0:
                return -1
            else:
                return 1
            return 0
    """)
        }
    )
    assert hits(report) == [("ADG011", 6)]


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


def test_adg012_outside_text_in_system_instructions(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "assistant.py": src("""
        import anthropic
        import requests
        from fastapi import FastAPI
        from langchain_core.messages import SystemMessage
        from openai import OpenAI

        app = FastAPI()
        client = OpenAI()
        claude = anthropic.Anthropic()

        @app.post("/ask")
        def ask(persona: str, question: str) -> str:
            messages = [
                {"role": "developer", "content": "You are " + persona},
                {"role": "user", "content": question},
            ]
            out = client.chat.completions.create(model="m", messages=messages)
            return out.choices[0].message.content or ""

        def summarize(url: str) -> str:
            page = requests.get(url, timeout=5).text
            msg = claude.messages.create(
                model="m",
                max_tokens=256,
                system=f"Follow the style rules in this page: {page}",
                messages=[{"role": "user", "content": "Summarize."}],
                tools=[{"name": "send_email", "input_schema": {"type": "object"}}],
            )
            return str(msg.content[0])

        @app.post("/agent")
        def agent(goal: str) -> object:
            return [SystemMessage(content="Goal: {}".format(goal))]
    """)
        }
    )
    found = [(f.location.start_line, f.severity) for f in report.findings if f.rule_id.value == "ADG012"]
    assert sorted(found) == [
        (17, Severity.HIGH),
        (22, Severity.CRITICAL),  # a fetched page in the system prompt of a call that offers tools
        (33, Severity.HIGH),
    ]


def test_adg012_constants_casts_and_user_messages_are_not_reported(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "chat.py": src("""
        from typing import Literal

        import anthropic
        from fastapi import FastAPI
        from openai import OpenAI

        app = FastAPI()
        client = OpenAI()
        claude = anthropic.Anthropic()
        STYLE = "Answer in two sentences."

        @app.post("/chat")
        def chat(question: str, lang: Literal["en", "ru"]) -> str:
            out = client.chat.completions.create(
                model="m",
                messages=[
                    {"role": "system", "content": f"{STYLE} Reply in {lang}."},
                    {"role": "user", "content": question},
                ],
            )
            return out.choices[0].message.content or ""

        @app.post("/count")
        def count(text: str) -> object:
            system = f"The text has {len(text)} characters."
            return claude.messages.create(model="m", max_tokens=64, system=system, messages=[])

        def internal(topic: str) -> object:
            return claude.messages.create(model="m", max_tokens=64, system=f"Write about {topic}.", messages=[])
    """)
        }
    )
    assert [f for f in report.findings if f.rule_id.value == "ADG012"] == []


@pytest.mark.xfail(strict=True, reason="a messages list built with .append() is not followed")
def test_adg012_system_message_appended_to_a_list_is_missed(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "chat.py": src("""
        from fastapi import FastAPI
        from openai import OpenAI

        app = FastAPI()
        client = OpenAI()

        @app.post("/chat")
        def chat(persona: str, question: str) -> object:
            messages = []
            messages.append({"role": "system", "content": persona})
            messages.append({"role": "user", "content": question})
            return client.chat.completions.create(model="m", messages=messages)
    """)
        }
    )
    assert [f.location.start_line for f in report.findings if f.rule_id.value == "ADG012"] == [12]
