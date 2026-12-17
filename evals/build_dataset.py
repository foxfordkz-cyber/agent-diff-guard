"""Build ``evals/dataset.json`` from the case definitions in this file.

Every case is written as a pre-image and a post-image of a tiny repository. The
builder commits the pre-image into a throw-away git repository, applies the
post-image, and records the real ``git diff``. Expected findings are marked in
post-image source with a trailing ``# expect: ADG001[,ADG002]`` comment; the
marker is stripped before the diff is taken and turned into an exact
``(rule_id, path, line)`` label, so no line number is counted by hand.

It also writes, for every case, the unified diff to ``evals/diffs/NN_<id>.diff``
and the pre-image to ``evals/fixtures/<id>/``, so ``git apply`` of the diff inside
a copy of the fixture reproduces the post-image.

Run ``python evals/build_dataset.py`` to regenerate, or with ``--check`` to fail
when the committed dataset, diffs or fixtures are stale.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EVALS_DIR = Path(__file__).parent
DATASET_PATH = EVALS_DIR / "dataset.json"
GENERATED_DIRS = ("diffs", "fixtures")
MARKER = re.compile(r"\s*# expect: (ADG\d{3}(?:,ADG\d{3})*)\s*$")
HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
GIT_ENV = {
    "GIT_AUTHOR_NAME": "adg-dataset",
    "GIT_AUTHOR_EMAIL": "adg-dataset@localhost",
    "GIT_COMMITTER_NAME": "adg-dataset",
    "GIT_COMMITTER_EMAIL": "adg-dataset@localhost",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
    "GIT_CONFIG_NOSYSTEM": "1",
    "HOME": os.devnull,
}


def src(text: str) -> str:
    """Dedent a triple-quoted source block and drop its leading newline."""
    return textwrap.dedent(text).lstrip("\n")


PYPROJECT = src(
    """
    [project]
    name = "sample-service"
    version = "0.1.0"
    requires-python = ">=3.11"
    dependencies = [
      "requests>=2.31",
      "httpx>=0.27",
      "flask>=3.0",
      "fastapi>=0.110",
      "sqlalchemy>=2.0",
      "django>=5.0",
      "PyYAML>=6.0",
      "openai>=1.30",
      "anthropic>=0.30",
    ]
    """
)


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    kind: str
    rules: tuple[str, ...]
    notes: str
    pre: Mapping[str, str]
    post: Mapping[str, str | None]
    renames: Mapping[str, str] = field(default_factory=dict)
    expected_parse_issues: tuple[str, ...] = ()


CASES: tuple[Case, ...] = (
    Case(
        id="c01-sqli-fstring",
        title="Agent adds search helpers that build SQL with f-strings and %-formatting",
        kind="positive",
        rules=("ADG004",),
        notes="Direct f-string into execute, and a %-formatted query bound to a local name first.",
        pre={
            "pyproject.toml": PYPROJECT,
            "app/__init__.py": "",
            "app/repository.py": src(
                """
                import sqlite3


                def get_user(conn: sqlite3.Connection, user_id: int) -> tuple[object, ...] | None:
                    cur = conn.cursor()
                    cur.execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
                    return cur.fetchone()
                """
            ),
        },
        post={
            "app/repository.py": src(
                """
                import sqlite3


                def get_user(conn: sqlite3.Connection, user_id: int) -> tuple[object, ...] | None:
                    cur = conn.cursor()
                    cur.execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
                    return cur.fetchone()


                def search_users(conn: sqlite3.Connection, term: str) -> list[tuple[object, ...]]:
                    cur = conn.cursor()
                    cur.execute(f"SELECT id, email FROM users WHERE email LIKE '%{term}%'")  # expect: ADG004
                    return cur.fetchall()


                def count_by_status(conn: sqlite3.Connection, status: str) -> int:
                    query = "SELECT COUNT(*) FROM orders WHERE status = '%s'" % status
                    row = conn.execute(query).fetchone()  # expect: ADG004
                    return int(row[0])
                """
            ),
        },
    ),
    Case(
        id="c02-sqli-hard-negative",
        title="Parameterised queries, constant table names and bound LIKE patterns",
        kind="hard_negative",
        rules=("ADG004",),
        notes="f-strings appear, but only in parameters or around module constants.",
        pre={"pyproject.toml": PYPROJECT, "app/__init__.py": ""},
        post={
            "app/queries.py": src(
                """
                import sqlite3

                from sqlalchemy import text
                from sqlalchemy.orm import Session

                USERS_TABLE = "users"
                ARCHIVE_TABLE = "users_archive"


                def find_by_email(conn: sqlite3.Connection, term: str) -> list[tuple[object, ...]]:
                    cur = conn.cursor()
                    cur.execute("SELECT id FROM users WHERE email LIKE ?", (f"%{term}%",))
                    return cur.fetchall()


                def get_user(conn: sqlite3.Connection, user_id: int) -> tuple[object, ...] | None:
                    cur = conn.cursor()
                    cur.execute(f"SELECT id, email FROM {USERS_TABLE} WHERE id = ?", (user_id,))
                    return cur.fetchone()


                def archive(session: Session, user_id: int) -> None:
                    stmt = text(f"INSERT INTO {ARCHIVE_TABLE} SELECT * FROM {USERS_TABLE} WHERE id = :uid")
                    session.execute(stmt.bindparams(uid=user_id))
                """
            ),
        },
    ),
    Case(
        id="c03-silent-except",
        title="Broad exception handlers swallowed to make a flaky import job pass",
        kind="mixed",
        rules=("ADG001",),
        notes="Two broad silent handlers; a narrow KeyError idiom and a logging handler must stay quiet.",
        pre={"pyproject.toml": PYPROJECT, "jobs/__init__.py": ""},
        post={
            "jobs/importer.py": src(
                """
                import json
                import logging

                logger = logging.getLogger(__name__)


                def import_rows(lines: list[str]) -> list[dict[str, object]]:
                    rows: list[dict[str, object]] = []
                    for line in lines:
                        try:
                            rows.append(json.loads(line))
                        except:  # expect: ADG001
                            continue
                    return rows


                def flush(rows: list[dict[str, object]], path: str) -> None:
                    try:
                        with open(path, "w", encoding="utf-8") as fh:
                            json.dump(rows, fh)
                    except Exception:  # expect: ADG001
                        pass


                def lookup(index: dict[str, int], key: str) -> int:
                    value = 0
                    try:
                        value = index[key]
                    except KeyError:
                        pass
                    return value


                def safe_flush(rows: list[dict[str, object]], path: str) -> None:
                    try:
                        flush(rows, path)
                    except Exception as exc:
                        logger.warning("flush failed: %s", exc)
                """
            ),
        },
    ),
    Case(
        id="c04-blocking-io-async",
        title="Blocking sleep and requests call inside an async polling loop",
        kind="mixed",
        rules=("ADG002",),
        notes="Nested sync helper and asyncio.to_thread(requests.get, ...) are the false-positive traps.",
        pre={"pyproject.toml": PYPROJECT, "worker/__init__.py": ""},
        post={
            "worker/poller.py": src(
                """
                import asyncio
                import time

                import requests

                BASE = "https://jobs.internal.example.com"


                async def poll_status(job_id: str) -> str:
                    for _ in range(10):
                        resp = requests.get(f"{BASE}/jobs/{job_id}", timeout=5)  # expect: ADG002
                        if resp.json()["done"]:
                            return "done"
                        time.sleep(1)  # expect: ADG002
                    return "timeout"


                async def poll_status_ok(job_id: str) -> str:
                    await asyncio.sleep(1)
                    resp = await asyncio.to_thread(requests.get, f"{BASE}/jobs/{job_id}", timeout=5)

                    def parse() -> str:
                        time.sleep(0)
                        return str(resp.json()["state"])

                    return parse()
                """
            ),
        },
    ),
    Case(
        id="c05-hallucinated-import-pyproject",
        title="Imports whose distribution names differ from module names, plus one invented SDK",
        kind="mixed",
        rules=("ADG003",),
        notes=(
            "yaml/jwt/bs4/dateutil resolve through the alias table; first-party, relative, "
            "optional and TYPE_CHECKING imports are exempt; stripe_payments_sdk is not declared."
        ),
        pre={
            "pyproject.toml": src(
                """
                [project]
                name = "billing"
                version = "1.2.0"
                requires-python = ">=3.11"
                dependencies = [
                  "PyYAML>=6",
                  "PyJWT>=2.8",
                  "python-dateutil",
                  "beautifulsoup4==4.12.3",
                  "requests",
                ]

                [project.optional-dependencies]
                fast = ["orjson>=3.10"]
                """
            ),
            "src/billing/__init__.py": "",
            "src/billing/models.py": src(
                """
                from dataclasses import dataclass


                @dataclass
                class Invoice:
                    number: str
                    total_cents: int
                """
            ),
            "src/billing/helpers.py": src(
                """
                def cents(value: float) -> int:
                    return round(value * 100)
                """
            ),
        },
        post={
            "src/billing/invoices.py": src(
                """
                from __future__ import annotations

                import json
                from typing import TYPE_CHECKING

                import jwt
                import stripe_payments_sdk  # expect: ADG003
                import yaml
                from bs4 import BeautifulSoup
                from dateutil import parser as date_parser

                from billing.models import Invoice

                from . import helpers

                try:
                    import ujson as fastjson
                except ImportError:
                    fastjson = json

                if TYPE_CHECKING:
                    from mypy_boto3_s3 import S3Client


                def parse_invoice(html: str, token: str, settings_yaml: str) -> Invoice:
                    claims = jwt.decode(token, options={"verify_signature": False})
                    settings = yaml.safe_load(settings_yaml)
                    soup = BeautifulSoup(html, "html.parser")
                    issued = date_parser.parse(soup.find("time").text)
                    stripe_payments_sdk.track(claims["sub"], issued.isoformat(), settings["currency"])
                    return Invoice(number=soup.title.text, total_cents=helpers.cents(1.0))


                def upload(client: S3Client, invoice: Invoice) -> None:
                    client.put_object(Bucket="invoices", Key=invoice.number, Body=fastjson.dumps({}))
                """
            ),
        },
    ),
    Case(
        id="c06-hallucinated-import-requirements",
        title="Agent invents LangChain add-on packages in a requirements.txt project",
        kind="positive",
        rules=("ADG003",),
        notes="requirements.txt with -r include, extras and index options; langchain-core maps to langchain_core.",
        pre={
            "requirements.txt": src(
                """
                -r requirements/base.txt
                --index-url https://pypi.org/simple
                fastapi[standard]==0.115.0  # web
                """
            ),
            "requirements/base.txt": src(
                """
                openai>=1.30
                langchain-core==0.2.10
                """
            ),
            "agent/__init__.py": "",
        },
        post={
            "agent/planner.py": src(
                """
                from fastapi import FastAPI
                from langchain_core.prompts import ChatPromptTemplate
                from langchain_toolkit_pro.agents import AutoAgent  # expect: ADG003
                from openai import OpenAI

                import pydantic_ai_helpers  # expect: ADG003

                app = FastAPI()
                client = OpenAI()
                prompt = ChatPromptTemplate.from_messages([("system", "Plan the task step by step.")])
                agent = AutoAgent(client=client, prompt=prompt, tools=pydantic_ai_helpers.default_tools())
                """
            ),
        },
    ),
    Case(
        id="c07-ssrf-flask",
        title="URL preview and webhook tester fetch user-supplied URLs",
        kind="positive",
        rules=("ADG005",),
        notes="Taint from request.args.get and request.get_json() through a subscript.",
        pre={"pyproject.toml": PYPROJECT, "web/__init__.py": ""},
        post={
            "web/preview.py": src(
                """
                import requests
                from flask import Flask, request

                app = Flask(__name__)


                @app.get("/preview")
                def preview() -> str:
                    target = request.args.get("url", "")
                    resp = requests.get(target, timeout=5)  # expect: ADG005
                    return resp.text[:500]


                @app.post("/webhooks/test")
                def test_webhook() -> dict[str, bool]:
                    payload = request.get_json()
                    hook = payload["callback"]
                    requests.post(hook, json={"ping": True}, timeout=3)  # expect: ADG005
                    return {"ok": True}
                """
            ),
        },
    ),
    Case(
        id="c08-ssrf-hard-negative",
        title="Route parameters used only in the path of a fixed internal host",
        kind="hard_negative",
        rules=("ADG005",),
        notes="Tainted values appear after a constant scheme://host/ prefix, which is path injection at most.",
        pre={"pyproject.toml": PYPROJECT, "gateway/__init__.py": ""},
        post={
            "gateway/routes.py": src(
                """
                import httpx
                from fastapi import FastAPI

                app = FastAPI()
                ORDERS_API = "https://orders.internal.example.com"
                client = httpx.AsyncClient(timeout=10)


                @app.get("/users/{user_id}")
                async def get_user(user_id: int) -> dict[str, object]:
                    resp = await client.get(f"https://users.internal.example.com/v1/users/{user_id}")
                    return dict(resp.json())


                @app.get("/orders/{order_id}")
                async def get_order(order_id: str) -> dict[str, object]:
                    resp = await client.get(f"{ORDERS_API}/v1/orders/{order_id}")
                    return dict(resp.json())
                """
            ),
        },
    ),
    Case(
        id="c09-hardcoded-secret",
        title="Agent pastes working credentials into settings and a client factory",
        kind="positive",
        rules=("ADG006",),
        notes="Module constant, keyword argument and dict value; the env lookup next to them is fine.",
        pre={"pyproject.toml": PYPROJECT, "config/__init__.py": ""},
        post={
            "config/settings.py": src(
                """
                import os

                import httpx

                DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///local.db")
                WEBHOOK_SECRET = "h7Kp2Qm9Lx4Rt8Zv1Wn6By3Cs5Jd0Fg"  # expect: ADG006
                DEFAULT_HEADERS = {"Accept": "application/json", "X-Api-Key": "Zt6Pq1Wm8Kx3Rv9Ln4Bc7Hd2Jf5Gs0Ya"}  # expect: ADG006


                def payments_client() -> httpx.Client:
                    return httpx.Client(
                        base_url="https://payments.example.com",
                        auth=("service", os.environ["PAYMENTS_USER"]),
                        headers={"Authorization": "Bearer placeholder"},
                        timeout=10,
                        event_hooks={"request": []},
                        params={"client_secret": "Qw3Er5Ty7Ui9Op2As4Df6Gh8Jk1Lz0Xc"},  # expect: ADG006
                    )
                """
            ),
        },
    ),
    Case(
        id="c10-secret-hard-negative",
        title="Secret-sounding names that hold URLs, paths, placeholders and env lookups",
        kind="hard_negative",
        rules=("ADG006",),
        notes="Every assignment has a secret-like name or a long random-looking value, but none is a secret.",
        pre={"pyproject.toml": PYPROJECT, "config/__init__.py": ""},
        post={
            "config/auth.py": src(
                """
                import os

                API_KEY = os.environ["PAYMENTS_API_KEY"]
                DB_PASSWORD = os.getenv("DB_PASSWORD", "")
                TOKEN_URL = "https://auth.internal.example.com/oauth2/token"
                SECRET_KEY_PATH = "/etc/app/secrets/signing.key"
                ACCESS_TOKEN_HEADER = "X-Access-Token-Authorization"
                DEFAULT_TOKEN = "your-token-here-replace-me-please"
                CLIENT_SECRET = "${CLIENT_SECRET_FROM_VAULT_PATH}"
                password_field = "password_confirmation_input"
                GIT_SHA = "4f2a9c1e7b3d8f6a0e5c2b9d7f1a3e8c"
                """
            ),
        },
    ),
    Case(
        id="c11-orm-n-plus-one",
        title="Order export queries customers and line items once per order",
        kind="positive",
        rules=("ADG007",),
        notes="Django ORM in a for loop and in a list comprehension; the loop's own iterable is a bulk query.",
        pre={
            "pyproject.toml": PYPROJECT,
            "orders/__init__.py": "",
            "orders/models.py": src(
                """
                from django.db import models


                class Customer(models.Model):
                    name = models.CharField(max_length=200)


                class Order(models.Model):
                    customer = models.ForeignKey(Customer, on_delete=models.CASCADE)


                class LineItem(models.Model):
                    order = models.ForeignKey(Order, on_delete=models.CASCADE)
                """
            ),
        },
        post={
            "orders/export.py": src(
                """
                from orders.models import Customer, LineItem, Order


                def export_orders(order_ids: list[int]) -> list[dict[str, object]]:
                    rows = []
                    for order in Order.objects.filter(id__in=order_ids):
                        customer = Customer.objects.get(pk=order.customer_id)  # expect: ADG007
                        items = LineItem.objects.filter(order=order).count()  # expect: ADG007
                        rows.append({"id": order.id, "customer": customer.name, "items": items})
                    return rows


                def item_counts(order_ids: list[int]) -> list[int]:
                    return [LineItem.objects.filter(order_id=oid).count() for oid in order_ids]  # expect: ADG007
                """
            ),
        },
    ),
    Case(
        id="c12-orm-hard-negative",
        title="Eager-loaded SQLAlchemy relationships, a literal-status loop and a retry loop",
        kind="hard_negative",
        rules=("ADG007",),
        notes="Queries inside loops that are bounded by literals or do not depend on the loop target.",
        pre={
            "pyproject.toml": PYPROJECT,
            "shop/__init__.py": "",
            "shop/models.py": src(
                """
                from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


                class Base(DeclarativeBase):
                    pass


                class Order(Base):
                    __tablename__ = "orders"
                    id: Mapped[int] = mapped_column(primary_key=True)
                    status: Mapped[str]
                """
            ),
        },
        post={
            "shop/reports.py": src(
                """
                import time

                from sqlalchemy import func, select
                from sqlalchemy.orm import Session, selectinload

                from shop.models import Order


                def load_orders(session: Session, ids: list[int]) -> list[Order]:
                    stmt = select(Order).where(Order.id.in_(ids)).options(selectinload(Order.items))
                    orders = list(session.scalars(stmt))
                    for order in orders:
                        order.total = sum(item.price for item in order.items)
                    return orders


                def status_counts(session: Session) -> dict[str, int]:
                    counts: dict[str, int] = {}
                    for status in ("new", "paid", "shipped"):
                        counts[status] = session.scalar(select(func.count()).where(Order.status == status)) or 0
                    return counts


                def wait_for_orders(session: Session) -> int:
                    for _attempt in range(3):
                        total = session.scalar(select(func.count()).select_from(Order)) or 0
                        if total:
                            return total
                        time.sleep(0.5)
                    return 0
                """
            ),
        },
    ),
    Case(
        id="c13-missing-timeout",
        title="HTTP calls with no timeout through requests, a Session and httpx",
        kind="mixed",
        rules=("ADG008",),
        notes="**kwargs forwarding and httpx's default timeout are the false-positive traps.",
        pre={"pyproject.toml": PYPROJECT, "clients/__init__.py": ""},
        post={
            "clients/billing.py": src(
                """
                import httpx
                import requests

                session = requests.Session()


                def send_invoice(url: str, payload: dict[str, object]) -> int:
                    resp = requests.post(url, json=payload)  # expect: ADG008
                    return resp.status_code


                def fetch_rates() -> dict[str, float]:
                    return dict(session.get("https://rates.example.com/latest").json())  # expect: ADG008


                def report_client() -> httpx.Client:
                    return httpx.Client(timeout=None)  # expect: ADG008


                def well_behaved(url: str, **kwargs: object) -> list[int]:
                    a = requests.get(url, timeout=(3, 10))
                    b = requests.get(url, **kwargs)
                    c = httpx.get(url)
                    return [a.status_code, b.status_code, c.status_code]
                """
            ),
        },
    ),
    Case(
        id="c14-mutable-default",
        title="List, dict, set and defaultdict used as parameter defaults",
        kind="mixed",
        rules=("ADG009",),
        notes="None, tuple, frozenset() defaults and dataclass default_factory must stay quiet.",
        pre={"pyproject.toml": PYPROJECT, "util/__init__.py": ""},
        post={
            "util/tags.py": src(
                """
                from collections import defaultdict
                from dataclasses import dataclass, field


                def add_tag(tag: str, tags: list[str] = []) -> list[str]:  # expect: ADG009
                    tags.append(tag)
                    return tags


                def merge(
                    base: dict[str, int] = {},  # expect: ADG009
                    *,
                    extra: set[str] = set(),  # expect: ADG009
                    counts: defaultdict[str, int] = defaultdict(int),  # expect: ADG009
                ) -> dict[str, int]:
                    merged = dict(base)
                    for key in extra:
                        merged[key] = counts[key]
                    return merged


                def safe(
                    tags: list[str] | None = None,
                    dims: tuple[int, int] = (1, 2),
                    frozen: frozenset[str] = frozenset(),
                ) -> int:
                    return len(tags or []) + dims[0] + len(frozen)


                @dataclass
                class Bag:
                    items: list[str] = field(default_factory=list)
                """
            ),
        },
    ),
    Case(
        id="c15-unsafe-deserialization",
        title="yaml.load, pickle.loads and eval on untrusted data next to their safe twins",
        kind="mixed",
        rules=("ADG010",),
        notes="FullLoader is still unsafe; SafeLoader, safe_load, literal_eval and eval of a literal are fine.",
        pre={"pyproject.toml": PYPROJECT, "loader/__init__.py": ""},
        post={
            "loader/config.py": src(
                """
                import ast
                import json
                import pickle

                import yaml


                def load_config(path: str) -> object:
                    with open(path, encoding="utf-8") as fh:
                        return yaml.load(fh)  # expect: ADG010


                def load_model(blob: bytes) -> object:
                    return pickle.loads(blob)  # expect: ADG010


                def calc(expr: str) -> object:
                    return eval(expr)  # expect: ADG010


                def load_trusted(path: str) -> object:
                    with open(path, encoding="utf-8") as fh:
                        return yaml.load(fh, Loader=yaml.FullLoader)  # expect: ADG010


                def safe_variants(text: str, raw: str) -> list[object]:
                    return [
                        yaml.safe_load(text),
                        yaml.load(text, Loader=yaml.SafeLoader),
                        ast.literal_eval(raw),
                        eval("2 + 2"),
                        json.loads(raw),
                    ]
                """
            ),
        },
    ),
    Case(
        id="c16-dead-stub",
        title="Concrete stubs left behind next to legitimate abstract and overload declarations",
        kind="mixed",
        rules=("ADG011",),
        notes=(
            "A concrete subclass's NotImplementedError and a docstring+pass function are stubs; "
            "ABC/Protocol/overload declarations are not."
        ),
        pre={"pyproject.toml": PYPROJECT, "notify/__init__.py": ""},
        post={
            "notify/channels.py": src(
                """
                from abc import ABC, abstractmethod
                from typing import Protocol, overload


                class Notifier(ABC):
                    @abstractmethod
                    def send(self, msg: str) -> None: ...


                class Store(Protocol):
                    def get(self, key: str) -> bytes: ...


                class EmailNotifier(Notifier):
                    def send(self, msg: str) -> None:  # expect: ADG011
                        raise NotImplementedError("TODO: wire SMTP")


                def calculate_refund(order_id: int, amount: float) -> float:  # expect: ADG011
                    \"\"\"Calculate the refund for a partially shipped order.\"\"\"
                    pass


                @overload
                def normalize(value: str) -> str: ...
                @overload
                def normalize(value: bytes) -> bytes: ...
                def normalize(value: str | bytes) -> str | bytes:
                    return value.strip()
                """
            ),
        },
    ),
    Case(
        id="c17-prompt-injection",
        title="Request data interpolated into system prompts for OpenAI and Anthropic",
        kind="mixed",
        rules=("ADG012",),
        notes="User text in the user role is the intended channel and must not be flagged.",
        pre={"pyproject.toml": PYPROJECT, "assistant/__init__.py": ""},
        post={
            "assistant/api.py": src(
                """
                import anthropic
                from fastapi import FastAPI, Request
                from openai import OpenAI

                app = FastAPI()
                client = OpenAI()
                claude = anthropic.Anthropic()


                @app.post("/support/chat")
                async def chat(request: Request) -> dict[str, str]:
                    body = await request.json()
                    persona = body["persona"]
                    completion = client.chat.completions.create(  # expect: ADG012
                        model="gpt-4o-mini",
                        messages=[
                            {"role": "system", "content": f"You are a support agent. Persona: {persona}"},
                            {"role": "user", "content": body["message"]},
                        ],
                    )
                    return {"answer": completion.choices[0].message.content or ""}


                @app.post("/summarize")
                def summarize(doc_title: str, text: str) -> str:
                    msg = claude.messages.create(  # expect: ADG012
                        model="summary-model",
                        max_tokens=512,
                        system="Summarize documents titled: " + doc_title,
                        messages=[{"role": "user", "content": text}],
                    )
                    return str(msg.content[0].text)


                @app.post("/translate")
                def translate(text: str) -> str:
                    out = client.chat.completions.create(
                        model="gpt-4o-mini",
                        messages=[
                            {"role": "system", "content": "Translate the user's message to English."},
                            {"role": "user", "content": text},
                        ],
                    )
                    return out.choices[0].message.content or ""
                """
            ),
        },
    ),
    Case(
        id="c18-mixed-agent-endpoint",
        title="A realistic agent-written FastAPI report endpoint with six separate problems",
        kind="mixed",
        rules=("ADG001", "ADG002", "ADG003", "ADG004", "ADG008", "ADG011"),
        notes="Several rules on one PR, including two on the same line.",
        pre={
            "pyproject.toml": PYPROJECT,
            "reports/__init__.py": "",
            "reports/db.py": src(
                """
                from sqlalchemy import create_engine
                from sqlalchemy.orm import Session

                engine = create_engine("sqlite:///reports.db")


                def get_session() -> Session:
                    return Session(engine)
                """
            ),
        },
        post={
            "reports/api.py": src(
                """
                import reportlab_charts_pro  # expect: ADG003
                import requests
                from fastapi import APIRouter
                from sqlalchemy import text

                from reports.db import get_session

                router = APIRouter()


                @router.get("/reports/{team}")
                async def team_report(team: str, days: int = 30) -> dict[str, object]:
                    session = get_session()
                    rows = session.execute(text(f"SELECT * FROM events WHERE team = '{team}'")).all()  # expect: ADG004
                    weather = requests.get("https://api.weather.example.com/v1/today").json()  # expect: ADG002,ADG008
                    chart = None
                    try:
                        chart = reportlab_charts_pro.bar(build_summary(rows, weather), days=days)
                    except Exception:  # expect: ADG001
                        pass
                    return {"team": team, "rows": len(rows), "chart": chart}


                def build_summary(rows: list[object], weather: object) -> dict[str, object]:  # expect: ADG011
                    pass
                """
            ),
        },
    ),
    Case(
        id="c19-clean-refactor",
        title="Pure refactor: type hints, logging and a helper extraction",
        kind="clean",
        rules=(),
        notes="A typical good PR; any finding here is a false alarm.",
        pre={
            "pyproject.toml": PYPROJECT,
            "textutil/__init__.py": "",
            "textutil/slug.py": src(
                """
                import re


                def slugify(s):
                    s = s.lower().strip()
                    s = re.sub(r"[^a-z0-9]+", "-", s)
                    return s.strip("-")


                def unique_slug(s, existing):
                    base = slugify(s)
                    n = 1
                    slug = base
                    while slug in existing:
                        n += 1
                        slug = base + "-" + str(n)
                    return slug
                """
            ),
        },
        post={
            "textutil/slug.py": src(
                """
                import logging
                import re

                logger = logging.getLogger(__name__)
                _NON_ALNUM = re.compile(r"[^a-z0-9]+")


                def slugify(value: str) -> str:
                    normalized = value.lower().strip()
                    return _NON_ALNUM.sub("-", normalized).strip("-")


                def _with_suffix(base: str, n: int) -> str:
                    return f"{base}-{n}"


                def unique_slug(value: str, existing: set[str]) -> str:
                    base = slugify(value)
                    candidate, n = base, 1
                    while candidate in existing:
                        n += 1
                        candidate = _with_suffix(base, n)
                    if n > 1:
                        logger.debug("slug %s collided %d times", base, n - 1)
                    return candidate
                """
            ),
        },
    ),
    Case(
        id="c20-syntax-error",
        title="One file with a syntax error and one valid file with a finding in the same diff",
        kind="robustness",
        rules=("ADG009",),
        notes="The broken file becomes a parse issue; the other file must still be scanned.",
        pre={"pyproject.toml": PYPROJECT, "svc/__init__.py": ""},
        post={
            "svc/broken.py": src(
                """
                def handler(event:
                    return event["body"]
                """
            ),
            "svc/good.py": src(
                """
                def collect(item: str, acc: list[str] = []) -> list[str]:  # expect: ADG009
                    acc.append(item)
                    return acc
                """
            ),
        },
        expected_parse_issues=("svc/broken.py",),
    ),
    Case(
        id="c21-non-python-files",
        title="Docs, YAML, a workflow, JavaScript and a .pyi stub; nothing Python to analyse",
        kind="clean",
        rules=(),
        notes="v1 analyses .py only. The YAML key and the JS eval are out of scope by design.",
        pre={"pyproject.toml": PYPROJECT, "README.md": "# Sample\n"},
        post={
            "README.md": "# Sample\n\nRun `make dev` to start.\n",
            "deploy/config.yaml": "service:\n  name: sample\n  replicas: 2\n",
            ".github/workflows/ci.yml": src(
                """
                name: ci
                on: [push]
                jobs:
                  test:
                    runs-on: ubuntu-latest
                    steps:
                      - uses: actions/checkout@v4
                """
            ),
            "frontend/app.js": "export function run(code) {\n  return eval(code);\n}\n",
            "typings/vendor.pyi": "def fetch(url: str) -> bytes: ...\n",
        },
    ),
    Case(
        id="c22-preexisting-out-of-scope",
        title="File already contains issues; the diff touches other lines and adds one new problem",
        kind="mixed",
        rules=("ADG001", "ADG008", "ADG009", "ADG010"),
        notes="Pre-existing silent except, eval and mutable default are outside the diff and must not be reported.",
        pre={
            "pyproject.toml": PYPROJECT,
            "legacy/__init__.py": "",
            "legacy/tools.py": src(
                """
                import requests


                def run_expr(expr):
                    return eval(expr)


                def cache_get(key, cache={}):
                    return cache.get(key)


                def ping(url):
                    try:
                        return requests.get(url, timeout=2).ok
                    except:
                        pass
                """
            ),
        },
        post={
            "legacy/tools.py": src(
                """
                import requests


                def run_expr(expr):
                    return eval(expr)


                def cache_get(key, cache={}):
                    value = cache.get(key)
                    return value


                def ping(url):
                    try:
                        return requests.get(url, timeout=2).ok
                    except:
                        pass


                def download(url: str) -> bytes:
                    return requests.get(url).content  # expect: ADG008
                """
            ),
        },
    ),
    Case(
        id="c23-deletion-only",
        title="PR that removes vulnerable code",
        kind="clean",
        rules=(),
        notes="Deleted files and removed lines are never scanned.",
        pre={
            "pyproject.toml": PYPROJECT,
            "old/__init__.py": "",
            "old/unsafe.py": src(
                """
                import pickle


                def restore(blob):
                    return pickle.loads(blob)
                """
            ),
            "old/db.py": src(
                """
                def find(cur, name):
                    cur.execute(f"SELECT * FROM t WHERE name = '{name}'")
                    return cur.fetchall()


                def count(cur):
                    cur.execute("SELECT COUNT(*) FROM t")
                    return cur.fetchone()[0]
                """
            ),
        },
        post={
            "old/unsafe.py": None,
            "old/db.py": src(
                """
                def count(cur):
                    cur.execute("SELECT COUNT(*) FROM t")
                    return cur.fetchone()[0]
                """
            ),
        },
    ),
    Case(
        id="c24-aliased-imports",
        title="Dangerous calls hidden behind import aliases",
        kind="positive",
        rules=("ADG002", "ADG008", "ADG010"),
        notes="requests as rq, subprocess.run as sh, yaml.load as yload with Loader, pickle as pkl.",
        pre={"pyproject.toml": PYPROJECT, "sync/__init__.py": ""},
        post={
            "sync/job.py": src(
                """
                import pickle as pkl
                import requests as rq
                from subprocess import run as sh

                from yaml import Loader
                from yaml import load as yload


                async def sync_job(url: str, raw: bytes) -> object:
                    resp = rq.get(url)  # expect: ADG002,ADG008
                    sh(["rsync", "-a", "src/", "dst/"], check=True)  # expect: ADG002
                    cfg = yload(resp.text, Loader=Loader)  # expect: ADG010
                    return pkl.loads(raw), cfg  # expect: ADG010
                """
            ),
        },
    ),
    Case(
        id="c25-rename-and-new-dependency",
        title="Renamed module with an edit, and a dependency added to pyproject in the same PR",
        kind="robustness",
        rules=("ADG001", "ADG003"),
        notes="Findings use the new path; tenacity is declared by the same diff, so it is not hallucinated.",
        pre={
            "pyproject.toml": PYPROJECT,
            "services/__init__.py": "",
            "services/legacy_mailer.py": src(
                """
                import smtplib
                from email.message import EmailMessage

                SMTP_HOST = "smtp.internal.example.com"


                def build(to: str, subject: str, body: str) -> EmailMessage:
                    msg = EmailMessage()
                    msg["To"] = to
                    msg["Subject"] = subject
                    msg.set_content(body)
                    return msg


                def send(msg: EmailMessage) -> None:
                    with smtplib.SMTP(SMTP_HOST, timeout=10) as smtp:
                        smtp.send_message(msg)
                """
            ),
        },
        renames={"services/legacy_mailer.py": "services/mailer.py"},
        post={
            "pyproject.toml": PYPROJECT.replace('  "anthropic>=0.30",\n', '  "anthropic>=0.30",\n  "tenacity>=8.2",\n'),
            "services/mailer.py": src(
                """
                import smtplib
                from email.message import EmailMessage

                from tenacity import retry, stop_after_attempt

                SMTP_HOST = "smtp.internal.example.com"


                def build(to: str, subject: str, body: str) -> EmailMessage:
                    msg = EmailMessage()
                    msg["To"] = to
                    msg["Subject"] = subject
                    msg.set_content(body)
                    return msg


                @retry(stop=stop_after_attempt(3))
                def send(msg: EmailMessage) -> None:
                    with smtplib.SMTP(SMTP_HOST, timeout=10) as smtp:
                        smtp.send_message(msg)


                def send_quietly(msg: EmailMessage) -> None:
                    try:
                        send(msg)
                    except BaseException:  # expect: ADG001
                        pass
                """
            ),
        },
    ),
)


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, **GIT_ENV}
    result = subprocess.run(  # noqa: S603 - fixed git argv, no shell
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.stdout


def _strip_markers(text: str) -> tuple[str, list[tuple[int, str]]]:
    lines = text.split("\n")
    labels: list[tuple[int, str]] = []
    for number, line in enumerate(lines, start=1):
        match = MARKER.search(line)
        if match:
            labels.extend((number, rule_id) for rule_id in match.group(1).split(","))
            lines[number - 1] = line[: match.start()]
    return "\n".join(lines), labels


def _added_lines(diff: str) -> dict[str, set[int]]:
    """Map new-path -> added line numbers from a ``-U0`` git diff."""
    added: dict[str, set[int]] = {}
    path: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            path = None if target == "/dev/null" else target.removeprefix("b/")
            if path is not None:
                added.setdefault(path, set())
        elif path is not None and (match := HUNK_HEADER.match(line)):
            start, length = int(match.group(1)), int(match.group(2) or "1")
            added[path].update(range(start, start + length))
    return added


def build_case(case: Case, number: int) -> dict[str, Any]:
    if any(MARKER.search(text) for text in case.pre.values()):
        raise ValueError(f"{case.id}: markers are only allowed in post-images")
    with tempfile.TemporaryDirectory(prefix="adg-case-") as tmp:
        repo = Path(tmp)
        _git(repo, "init", "--quiet", "--initial-branch=main")
        for rel, text in case.pre.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "--quiet", "--allow-empty", "-m", "pre")
        for old, new in case.renames.items():
            (repo / new).parent.mkdir(parents=True, exist_ok=True)
            _git(repo, "mv", old, new)

        expected: list[dict[str, Any]] = []
        for rel, post_text in case.post.items():
            target = repo / rel
            if post_text is None:
                _git(repo, "rm", "--quiet", rel)
                continue
            clean, labels = _strip_markers(post_text)
            expected.extend({"rule_id": rule, "path": rel, "line": line} for line, rule in labels)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(clean, encoding="utf-8", newline="\n")
        _git(repo, "add", "-A")
        diff = _git(repo, "diff", "--cached", "-M", "--no-color", "--no-ext-diff")
        diff_u0 = _git(repo, "diff", "--cached", "-M", "-U0", "--no-color", "--no-ext-diff")
        tracked = _git(repo, "ls-files").splitlines()
        files = {rel: (repo / rel).read_bytes().decode("utf-8") for rel in sorted(tracked)}

    added = _added_lines(diff_u0)
    for label in expected:
        if label["line"] not in added.get(label["path"], set()):
            raise ValueError(f"{case.id}: expected {label} is not on an added line")
    for rel, text in files.items():
        if rel.endswith(".py") and rel in case.post and rel not in case.expected_parse_issues:
            ast.parse(text, filename=rel)
    for rel in case.expected_parse_issues:
        try:
            ast.parse(files[rel], filename=rel)
        except SyntaxError:
            continue
        raise ValueError(f"{case.id}: {rel} was expected not to parse")

    expected.sort(key=lambda item: (item["path"], item["line"], item["rule_id"]))
    return {
        "id": case.id,
        "diff_path": f"diffs/{number:02d}_{case.id}.diff",
        "fixture_dir": f"fixtures/{case.id}",
        "title": case.title,
        "kind": case.kind,
        "rules": list(case.rules),
        "diff": diff,
        "files": files,
        "expected": expected,
        "expected_parse_issues": list(case.expected_parse_issues),
        "notes": case.notes,
    }


def build_dataset() -> dict[str, Any]:
    ids = [case.id for case in CASES]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate case ids")
    return {
        "version": 1,
        "generated_by": "evals/build_dataset.py",
        "cases": [build_case(case, number) for number, case in enumerate(CASES, start=1)],
    }


def generated_files(dataset: dict[str, Any]) -> dict[str, str]:
    """Every file the builder owns, keyed by POSIX path relative to ``evals/``."""
    out = {"dataset.json": render(dataset)}
    pre_images = {case.id: case.pre for case in CASES}
    for entry in dataset["cases"]:
        out[entry["diff_path"]] = entry["diff"]
        for rel, text in pre_images[entry["id"]].items():
            out[f"{entry['fixture_dir']}/{rel}"] = text
    return out


def on_disk_files() -> dict[str, str]:
    found = {"dataset.json": DATASET_PATH} if DATASET_PATH.exists() else {}
    for top in GENERATED_DIRS:
        for path in sorted((EVALS_DIR / top).rglob("*")):
            if path.is_file():
                found[path.relative_to(EVALS_DIR).as_posix()] = path
    return {rel: path.read_bytes().decode("utf-8") for rel, path in found.items()}


def render(dataset: dict[str, Any]) -> str:
    return json.dumps(dataset, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--check", action="store_true", help="fail if dataset.json is out of date")
    args = parser.parse_args(argv)
    wanted = generated_files(build_dataset())
    if args.check:
        current = on_disk_files()
        stale = sorted(rel for rel in wanted.keys() | current.keys() if wanted.get(rel) != current.get(rel))
        if stale:
            for rel in stale:
                print(f"stale: evals/{rel}", file=sys.stderr)
            print("run python evals/build_dataset.py", file=sys.stderr)
            return 1
        return 0
    for top in GENERATED_DIRS:
        shutil.rmtree(EVALS_DIR / top, ignore_errors=True)
    for rel, text in wanted.items():
        target = EVALS_DIR / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
