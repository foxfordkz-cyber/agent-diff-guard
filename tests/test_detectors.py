"""Each rule on real `git diff` output: positives, the false-positive guards from the spec, the
diff-scope promise, and documented limits. A limit that a later version should fix is written as
the correct expectation and marked `xfail(strict=True)`, so fixing it fails the test until the
marker is removed."""

from __future__ import annotations

from textwrap import dedent

import pytest
from conftest import Repo, ScanChange, hits, only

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


def test_adg004_local_constants_and_numbers_are_not_values_to_bind(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "db.py": src("""
        TABLE = "users"

        def safe(cur, secure, rows, n):
            column = "is_secure" if secure else "secure"
            offset = 0
            for table in ("a", "b"):
                cur.execute(f"select {column} from {table} limit 10 offset {offset}")
                offset += 10
            cur.execute(f"select * from {TABLE} limit {int(n)}")
            cur.execute("select %d" % len(rows))

        def unsafe(cur, TABLE, column, rows):
            cur.execute(f"select * from {TABLE}")
            order = "id"
            if column:
                order = column
            cur.execute(f"select * from t order by {order}")
            for name in rows:
                cur.execute(f"select * from {name}")
    """)
        }
    )
    assert hits(report) == [("ADG004", 13), ("ADG004", 17), ("ADG004", 19)]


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


def test_adg006_text_about_tokens_is_not_a_token(scan_change: ScanChange) -> None:
    # Every value here was reported as a critical credential on a published package.
    report = scan_change(
        {
            "consts.py": src("""
        GEN_AI_USAGE_INPUT_TOKENS = "gen_ai.usage.input_tokens"
        AUTH_TOKENS_UNAVAILABLE = "AuthTokensUnavailable"
        REVISION_SCRIPT_TOKEN = "REVISION_SCRIPT_FILENAME"
        REASON_CSRF_TOKEN_MISSING = "CSRF token missing."
        TOKENS_WEEKLY_TOOLTIP = "Number of tokens processed weekly by users 24/7"
        subject_token_type = "urn:ietf:params:oauth:token-type:id_token"
        RESET_PASSWORD_TEMPLATE = "account.password_reset_done"
        PASSWORD_MANAGER_CLIENT_2FA_BIND = "PasswordManagerClient2faBind"
        next_page_token = "eyJpZCI6MTIzNDU2Nzg5MH0k"
        CLIENT_SECRET_ENV = "ACME_BILLING_CLIENT_ID"
        AWS_KEY_IN_DOCS = "AKIAIOSFODNN7EXAMPLE"
        PEM_HEADER = "-----BEGIN PRIVATE KEY-----"
    """)
        }
    )
    assert hits(report) == []


def test_adg006_llm_provider_keys_and_word_passwords_are_reported(scan_change: ScanChange) -> None:
    # Assembled here so that no scanner takes this test file for a leak.
    body = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0FgT4uVwXyZa"
    keys = ["sk-" + "ant-api03-" + body, "sk-" + "proj-" + body, "AI" + "za" + body[:35], "hf" + "_" + body[:34]]
    pem = "-----BEGIN PRIVATE " + "KEY-----\\n" + body * 2
    lines = [f'client{i} = make("{k}")' for i, k in enumerate([*keys, pem])]
    lines.append('db = connect(password="velvet-Harbor-quick-Mango-fjord")')
    lines.append('SECRET_KEY = "super-secret-key-change-in-production"')
    report = scan_change({"app.py": "\n".join(lines) + "\n"})
    assert hits(report) == [("ADG006", n) for n in range(1, 8)]
    assert body not in report.model_dump_json()


def test_adg006_no_finding_of_any_rule_shows_the_secret(scan_change: ScanChange) -> None:
    # adg: ignore[ADG006] reason="made up for this test"
    secret = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0Fg"
    pem = "-----BEGIN PRIVATE " + "KEY-----\\\\n" + secret * 2
    report = scan_change(
        {
            "app.py": src(f"""
        import requests

        requests.get(url, headers=dict(api_key="{secret}")); é = 1
        def f(db, a, headers={{"api_key": "{secret}"}}):
            db.execute(f"select {{call(a, token='{secret}')}}")
        KEY = "{pem}"
        TOKEN = (
            "{secret}"
            "{secret}"
        ); eval(TOKEN + x)
    """)
        }
    )
    assert {f.rule_id.value for f in report.findings} == {"ADG004", "ADG006", "ADG008", "ADG009", "ADG010"}
    assert secret not in report.model_dump_json()
    call = next(f.location for f in report.findings if f.rule_id.value == "ADG008")
    assert call.snippet == 'requests.get(url, headers=dict(api_key="<REDACTED len=31>")); é = 1'
    assert call.end_column == len(f'requests.get(url, headers=dict(api_key="{secret}"))') + 1  # of the real source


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


FETCH = src("""
    import httpx
    import requests
    import yaml
    from fastapi import APIRouter
    from tenacity import retry, stop_after_attempt, wait_fixed
    from urllib.parse import urlsplit

    router = APIRouter()
    HOSTS = {"api.example.com"}

    @retry(
        wait=wait_fixed(1),
        stop=stop_after_attempt(3),
    )
    def rates(client, log):
        httpx.get(
            "https://rates.example.com",
            timeout=30,
        )
        try:
            client.ping()
        except Exception:
            log.exception("ping failed")
            pass
        return requests.get(
            "https://rates.example.com",
            timeout=5,
        )

    def settings(text):
        return yaml.load(
            text,
            Loader=yaml.SafeLoader,
        )

    @router.get("/preview")
    def preview(url: str):
        if urlsplit(url).hostname not in HOSTS:
            raise ValueError(url)
        return httpx.get(url).text

    def old(path):
        print(path)
        return requests.get(path)
""")


@pytest.mark.parametrize(
    ("deleted", "expected"),
    [
        ("        timeout=5,\n", ("ADG008", "return requests.get(")),
        ("        timeout=30,\n", ("ADG008", "httpx.get(")),  # httpx has a default, but the limit was chosen
        ("    stop=stop_after_attempt(3),\n", ("ADG008", "@retry(")),
        ("        Loader=yaml.SafeLoader,\n", ("ADG010", "return yaml.load(")),
        ('        log.exception("ping failed")\n', ("ADG001", "except Exception:")),
        (
            "    if urlsplit(url).hostname not in HOSTS:\n        raise ValueError(url)\n",
            ("ADG005", "return httpx.get(url).text"),
        ),
    ],
    ids=["timeout", "default", "stop", "Loader", "log", "host check"],
)
def test_deleting_the_line_that_prevented_a_finding_reports_it(
    scan_change: ScanChange, deleted: str, expected: tuple[str, str]
) -> None:
    assert FETCH.count(deleted) == 1
    after = FETCH.replace(deleted, "")
    report = scan_change({"app.py": after}, {"app.py": FETCH})
    lines = after.split("\n")
    assert [(rule, lines[line - 1].strip()) for rule, line in hits(report)] == [expected]
    assert report.findings[0].message.endswith("the change deleted what prevented this.")


def test_deleting_other_lines_does_not_report_old_findings(scan_change: ScanChange) -> None:
    # `old` has had no timeout before, and an edited function keeps the finding it had
    after = FETCH.replace("    print(path)\n", "")
    report = scan_change({"app.py": after}, {"app.py": FETCH})
    assert hits(report) == []
    assert report.files_scanned == ["app.py"]


def test_a_finding_that_moves_or_is_copied_is_not_blamed_on_a_deletion(scan_change: ScanChange) -> None:
    before = src("""
        import os
        import requests

        def copy(src, dst):
            print(src)
            for item in src:
                if dst:
                    try:
                        os.remove(item)
                    except Exception:
                        pass

        def touch(url):
            \"\"\"Test the endpoint\"\"\"
            answer = requests.get(url)
            return answer
    """)
    after = src("""
        import os
        import requests

        def copy(src, dst):
            def one(item):
                if dst:
                    try:
                        os.remove(item)
                    except Exception:
                        pass
            for item in src:
                one(item)

        def touch(url):
            answer = requests.get(url)
            while answer.status_code == 504:
                answer = requests.get(url)
            return answer
    """)
    report = scan_change({"app.py": after}, {"app.py": before})
    assert hits(report) == [("ADG008", 17)]  # the added call, on its own line


def test_a_deletion_is_not_checked_against_another_version_of_the_file(repo: Repo) -> None:
    repo.write({"app.py": FETCH})
    repo.commit()
    repo.write({"app.py": FETCH.replace("        timeout=5,\n", "")})
    diff = repo.diff()
    report = scan(diff, MemorySource({"app.py": FETCH}))
    assert report.findings == [] and "not the version in the diff" in report.parse_issues[0].message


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


def test_adg009_fastapi_copies_the_defaults_of_a_route(scan_change: ScanChange) -> None:
    code = """
        from typing import Annotated
        from fastapi import FastAPI, Query

        app = FastAPI()

        @app.get("/items")
        def items(q: Annotated[list[str], Query()] = []):
            return q

        def helper(q=[]):
            return q
    """
    assert hits(scan_change({"api.py": src(code)})) == [("ADG009", 10)]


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


def test_adg010_a_round_trip_of_the_programs_own_object_is_not_reported(scan_change: ScanChange) -> None:
    code = "import pickle\ncopy = pickle.loads(pickle.dumps(obj, 5))\nbad = pickle.loads(blob)\n"
    assert hits(scan_change({"app.py": code})) == [("ADG010", 3)]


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


def test_adg004_names_cannot_be_bound_parameters(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "db.py": src("""
        from settings import TABLE

        class Store:
            def setting(self, cur, key):
                cur.execute("select v from {t} where k = %s".format(t=self.table), (key,))
                cur.execute("delete from %s where a like '%%x'" % self.table)
                cur.execute(f"drop table if exists {TABLE}")

            def caller(self, cur, table, key):
                cur.execute("select v from " + table)
                cur.execute(f"select v from {self.table} where k = '{key}'")
                cur.execute(f"select v from t order by {self.order}, {key}")
    """)
        }
    )
    found = {f.location.start_line: (f.severity, "bound parameters" in f.message) for f in only(report, "ADG004")}
    name, value = (Severity.MEDIUM, False), (Severity.HIGH, True)
    assert found == {5: name, 6: name, 7: name, 10: (Severity.HIGH, False), 11: value, 12: value}


def test_adg004_text_that_is_not_sql_and_numbers(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "cli.py": src("""
        def run(tester, cur, name, hours, minutes):
            tester.execute(f"install --all {name}")
            zone = f"{hours:+d}:{minutes:02d}"
            cur.execute(f"SET time_zone = '{zone}'")
            cur.execute(f"SET time_zone = '{name:>8}'")
            cur.execute(f"{name} {hours}")
    """)
        }
    )
    assert [f.location.start_line for f in only(report, "ADG004")] == [5, 6]


def test_adg006_names_and_public_keys_are_not_secrets(scan_change: ScanChange) -> None:
    body = "F8JMNjW1i2KbGUTaW1unnDdLSPCoyc52SGRU0JecaUh"
    lines = [
        f'POSTHOG_API_KEY = "phc_{body}"',
        'SECRET_ARN = "arn:aws:secretsmanager:eu-north-1:123456789012:secret:db-AbCdEf"',
        'SECRET_BLOCK = "turbopuffer-api-key"',
        f'OTHER_API_KEY = "{body}"',
    ]
    assert hits(scan_change({"settings.py": "\n".join(lines) + "\n"})) == [("ADG006", 4)]


def test_adg007_a_python_set_is_not_a_related_manager(scan_change: ScanChange) -> None:
    code = src("""
        from django.db import models

        def f(authors, wanted):
            for a in authors:
                if a.type_set.isdisjoint(wanted):
                    print(a.book_set.count())
    """)
    assert hits(scan_change({"q.py": code})) == [("ADG007", 6)]


def test_adg010_tests_unpickle_and_evaluate_their_own_data(scan_change: ScanChange) -> None:
    code = "import pickle\nimport yaml\n\neval(repr(x))\npickle.loads(blob)\nyaml.load(text)\n"
    assert hits(scan_change({"tests/test_x.py": code})) == [("ADG010", 6)]  # PyYAML 6 raises TypeError
    assert hits(scan_change({"x.py": code})) == [("ADG010", 4), ("ADG010", 5), ("ADG010", 6)]


def test_adg011_a_decorator_that_registers_the_function_keeps_it(scan_change: ScanChange) -> None:
    code = src("""
        import functools
        import pytest

        @mcp.tool(version="1")
        def charge(a):
            return a
        @mcp.tool(version="2")
        def charge(a):
            return a + 1

        @functools.cache
        def total(a):
            return a
        @functools.cache
        def total(a):
            return a + 1

        @pytest.mark.slow
        def test_a():
            assert total(1)
        def test_a():
            assert total(2)
    """)
    assert [f.location.start_line for f in only(scan_change({"tools.py": code}), "ADG011")] == [15, 21]
    flask = "from flask import Flask\n" + code  # raises "View function mapping is overwriting an existing endpoint"
    assert [f.location.start_line for f in only(scan_change({"views.py": flask}), "ADG011")] == [9, 16, 22]


def test_adg010_loaders_and_setup_scripts(scan_change: ScanChange) -> None:
    code = src("""
        import yaml
        from project.yaml import OwnLoader

        class Strict(yaml.SafeLoader):
            pass

        class Loose(yaml.Loader):
            pass

        def read(f):
            return yaml.load(f, Loader=Strict), yaml.load(f, Loader=yaml.UnsafeLoader)

        def other(f):
            return yaml.load(f, Loader=OwnLoader)

        def loose(f):
            return yaml.load(f, Loader=Loose)
    """)
    version = 'scope = {}\nwith open("pkg/version.py") as f:\n    exec(f.read(), scope)\n'
    report = scan_change({"load.py": code, "setup.py": version, "plugin.py": version})
    found = {(f.location.path, f.location.start_line): f.severity for f in only(report, "ADG010")}
    assert found == {
        ("load.py", 11): Severity.HIGH,
        ("load.py", 14): Severity.MEDIUM,  # another file defines it: it may be a safe one
        ("load.py", 17): Severity.HIGH,
        ("plugin.py", 3): Severity.HIGH,
    }


def test_adg009_and_adg011_skip_declarations(scan_change: ScanChange) -> None:
    code = src("""
        import sys
        from project.compat import typing as t
        from typing import TYPE_CHECKING

        class Client:
            if sys.version_info >= (3, 11) and TYPE_CHECKING:
                def get(self, url: str) -> bytes: ...
            else:
                def get(self, url):
                    return url

            @t.overload
            def put(self, url: str, tags=[]) -> bytes: ...
            @t.overload
            def put(self, url: bytes, tags=[]) -> bytes: ...
            def put(self, url, tags=()):
                return url

        def stub(url: str) -> bytes: ...
    """)
    assert [n for rule, n in hits(scan_change({"client.py": code})) if rule != "ADG003"] == [19]
    assert {rule for rule, _ in hits(scan_change({"tests/test_client.py": code}))} == {"ADG003"}


def test_adg010_only_the_module_and_only_data_from_outside(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "load.py": src("""
        import marshal
        from ruamel.yaml import YAML

        yaml = YAML(typ="safe")

        def read(f):
            return yaml.load(f)

        def make():
            code = ("def f(*, a):"
                    "    return a")
            scope = {}
            exec(code, {}, scope)
            return scope["f"]

        def run(code):
            exec(code)

        def restore(data):
            return marshal.loads(data)

        def store(data, f):
            marshal.dump(data, f)
    """)
        }
    )
    found = [(f.location.start_line, f.message) for f in report.findings if f.rule_id.value == "ADG010"]
    assert [line for line, _ in found] == [17, 20]
    assert "can crash the interpreter" in found[1][1]  # marshal does not run code, unlike pickle


def test_adg011_refusals_mixins_and_empty_generators_are_deliberate(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "query.py": src("""
        class Query:
            def where(self, *parts):
                return [self, *parts]
            def limit(self, n):
                return [self, n]

        class Insert(Query):
            def where(self, *parts):
                raise NotImplementedError("INSERT cannot have a WHERE clause")
            def limit(self, n):
                raise NotImplementedError("limit is not implemented yet")

        class Redirects:
            def send(self, request) -> bytes: ...
            def close(self) -> bytes: ...

        class Session(Redirects):
            def send(self, request) -> bytes:
                return bytes(request)

        def nothing():
            if False:
                yield
    """)
        }
    )
    assert [f.location.start_line for f in report.findings if f.rule_id.value == "ADG011"] == [10, 15]


def test_adg011_overrides_and_redefinitions_that_do_work(scan_change: ScanChange) -> None:
    report = scan_change(
        {
            "work.py": src("""
        import abc
        from typing import TYPE_CHECKING

        class Base:
            def kind(self):
                return "base"
            def rotate(self):
                raise NotImplementedError("subclasses")
            def on_text(self):
                pass

        class Child(Base):
            def kind(self):
                return "child"
            def rotate(self):
                raise NotImplementedError
            def on_text(self):
                pass

        class Job:
            @hybrid_property
            def duration(self):
                return self.end - self.start
            @duration.expression
            def duration(cls):
                return cls.end - cls.start
            if TYPE_CHECKING:
                def typed(self) -> int: ...

        @bindings.add("c-x")
        def _(event):
            event.exit()
        @bindings.add("c-y")
        def _(event):
            event.yank()

        def probe(check):
            class Module:
                app = 1
            check(Module)
            class Module:
                app = 2
            check(Module)

        def done():
            raise RuntimeError("no")
            pass

        class Sender(abc.ABC):
            @abc.abstractmethod
            def send(self): ...

        class Email(Sender):
            def send(self):
                raise NotImplementedError
    """)
        }
    )
    assert hits(report) == [("ADG011", 54)]  # Email.send: the abstract method was never written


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


def test_a_byte_order_mark_does_not_hide_the_file(scan_change: ScanChange) -> None:
    report = scan_change({"app.py": "\ufeffimport pickle\npickle.loads(x)\n"})
    assert hits(report) == [("ADG010", 2)] and report.parse_issues == []


def test_a_removed_timeout_is_found_in_a_file_with_a_byte_order_mark(scan_change: ScanChange) -> None:
    pre = "\ufeffimport httpx\nhttpx.get(u, timeout=5)\n"
    report = scan_change({"app.py": pre.replace(", timeout=5", "")}, {"app.py": pre})
    assert hits(report) == [("ADG008", 2)]


def test_snippets_after_a_form_feed_show_the_reported_line(scan_change: ScanChange) -> None:
    report = scan_change({"app.py": "x = 1\n\x0c\ny = 2\ndef f(a=[]):\n    return a\n"})
    [f] = report.findings
    assert (f.location.start_line, f.location.snippet) == (4, "def f(a=[]):")


def test_adg006_in_tests_only_a_vendor_key_stops_the_merge(scan_change: ScanChange) -> None:
    body = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0FgT4uVwXyZa"
    code = "\n".join(
        [
            f'VENDOR = "{"gh" + "p_" + body[:36]}"',
            f'PEM = "{"-----BEGIN PRIVATE " + "KEY-----"}\\n{body * 2}"',
            f'API_TOKEN = "{body[:24]}"',
            'CLIENT_SECRET = "signing-value-nobody-else-has"',
            'OTHER_SECRET = "wrong_secret_that_does_not_match"',
        ]
    )
    report = scan_change({"tests/test_auth.py": code + "\n"})
    found = {f.location.start_line: f.severity for f in report.findings}
    assert found == {1: Severity.CRITICAL, 2: Severity.MEDIUM, 3: Severity.MEDIUM}
    report = scan_change({"auth.py": code + "\n"})
    assert {f.location.start_line: f.severity for f in report.findings} == dict.fromkeys(
        (1, 2, 3, 4), Severity.CRITICAL
    )


def test_test_code_is_one_level_milder_except_for_imports(scan_change: ScanChange) -> None:
    code = 'import requests\nimport nope_pkg\nTOKEN = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3"\nrequests.get(x)\n'
    in_test = {f.rule_id.value: f.severity for f in scan_change({"tests/test_app.py": code}).findings}
    assert in_test == {"ADG008": Severity.LOW, "ADG003": Severity.HIGH, "ADG006": Severity.MEDIUM}
    in_app = {f.rule_id.value: f.severity for f in scan_change({"testing_tools.py": code}).findings}
    assert in_app["ADG008"] == Severity.MEDIUM


def test_a_very_long_message_is_cut(scan_change: ScanChange) -> None:
    long = "{a}" + "".join(f"{{b_{'x' * 600}{i}}}" for i in range(3))
    report = scan_change({"app.py": f"def f(db, a):\n    db.execute(f'{long}')\n"})
    assert hits(report) == [("ADG004", 2)] and len(report.findings[0].message) == 1000


def test_a_file_nested_too_deeply_does_not_stop_the_others(scan_change: ScanChange) -> None:
    deep = "x = " + " + ".join(["a"] * 50_000) + "\n"
    report = scan_change({"deep.py": deep, "app.py": "import pickle\npickle.loads(x)\n"})
    assert hits(report) == [("ADG010", 2)] and report.files_scanned == ["app.py"]
    assert [(p.path, "too deeply" in p.message) for p in report.parse_issues] == [("deep.py", True)]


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


def test_only_secrets_are_reported_in_sample_input_for_tests(scan_change: ScanChange) -> None:
    # black keeps the input and the expected output of a case in one file: every function is there twice
    key = "gh" + "p_" + "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0FgT4uVwX"[:36]
    case = f'import made_up_package\n\ndef f():\n    return a\n\n# output\n\ndef f():\n    return b\n\nx = "{key}"\n'
    report = scan_change({"tests/data/cases/raw_string.py": case, "pkg/testdata/case.py": case})
    assert [f.rule_id.value for f in report.findings] == ["ADG006", "ADG006"]
    # not sample input: a test module, and a package that happens to be called data
    for path in ("tests/data/test_loader.py", "app/data/loader.py"):
        rules = {f.rule_id.value for f in scan_change({path: case}).findings}
        assert rules == {"ADG003", "ADG006", "ADG011"}, path


def test_adg006_a_key_in_a_header_and_a_signing_key(scan_change: ScanChange) -> None:
    value = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0Fg"
    code = src(f"""
        import os

        session.headers["X-Warehouse-Token"] = "{value}"
        session.headers["X-Request-Id"] = "{value}"
        SIGNING = os.environ.get("INVITE_SIGNING_KEY", "{value[::-1]}")
        ENCRYPTION_KEY = os.environ["ENCRYPTION_KEY"]
        settings["signing_key_name"] = "{value}"
    """)
    report = scan_change({"client.py": code})
    assert hits(report) == [("ADG006", 3), ("ADG006", 5)]
    assert value[::-1] not in report.model_dump_json()


def test_handlers_that_another_file_registers(scan_change: ScanChange) -> None:
    fastapi = src("""
        from typing import Annotated

        from fastapi import Depends, Header
        from .db import get_db

        CONTEXT = {}

        def authenticate(token: str = Header()):
            CONTEXT["user"] = token

        def audit(entry: str, db: Annotated[object, Depends(get_db)]):
            CONTEXT["last"] = entry

        def helper(entry: str, db=None):
            CONTEXT["last"] = entry
    """)
    django = src("""
        import functools

        import requests
        from django.contrib.auth.decorators import login_required
        from django.views.decorators.http import require_http_methods

        @login_required
        @require_http_methods(["POST"])
        def cover(request):
            return requests.get(request.POST["url"], timeout=5)

        @functools.cache
        def fetch(request):
            return requests.get(request.POST["url"], timeout=5)
    """)
    report = scan_change({"auth.py": fastapi, "covers.py": django})
    assert [(f.rule_id.value, f.location.path, f.location.start_line) for f in only(report, "ADG009")] == [
        ("ADG009", "auth.py", 9),
        ("ADG009", "auth.py", 12),
    ]
    assert [(f.location.path, f.location.start_line) for f in only(report, "ADG005")] == [("covers.py", 10)]


def test_adg007_a_related_manager_with_a_name_of_its_own(scan_change: ScanChange) -> None:
    code = src("""
        from .models import Team

        def overview(request, extra):
            teams = Team.objects.filter(org=request.org).prefetch_related("members")
            for team in teams:
                print(team.tickets.filter(status="open").count())
                print(team.members.all(), team.members.count())  # both use what was prefetched
                print(team.settings.get("color"), team.name.count("a"))
            for row in Team.objects.values("name"):
                print(row.filter(None).count())
            for other in extra:
                print(other.tickets.filter(status="open").count())
            return {t.pk: t.tickets.order_by("-opened").first() for t in Team.objects.all()}
    """)
    assert hits(scan_change({"teams.py": code})) == [("ADG007", 7), ("ADG007", 14)]
