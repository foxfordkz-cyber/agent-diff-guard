from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "django_get_per_item": """
        def owners(orders):
            for order in orders:
                order.owner = User.objects.get(id=order.user_id)  # hit
    """,
    "sqlalchemy_session_in_comprehension": """
        def names(session, ids):
            return [session.get(User, uid).name for uid in ids]  # hit
    """,
    "derived_loop_variable": """
        def totals(db, rows):
            for row in rows:
                key = row["account"]
                db.execute(select(Account).where(Account.id == key))  # hit
    """,
    "awaited_fetch_on_connection": """
        async def load(conn, ids):
            out = []
            async for uid in ids:
                out.append(await conn.fetchrow("SELECT * FROM u WHERE id=$1", uid))  # hit
            return out
    """,
}

NEGATIVE = {
    "bulk_query_before_loop": """
        def owners(orders):
            users = User.objects.filter(id__in=[o.user_id for o in orders])
            by_id = {u.id: u for u in users}
            for order in orders:
                order.owner = by_id[order.user_id]
    """,
    "query_independent_of_loop_variable": """
        def report(session, rows):
            for row in rows:
                total = session.scalar(select(func.count(User.id)))
                row.total = total
    """,
    "literal_iterable": """
        def seed(session):
            for name in ("admin", "staff"):
                session.get(Role, name)
    """,
    "http_session_is_not_a_database": """
        import requests

        session = requests.Session()

        def pages(urls):
            return [session.get(u, timeout=5) for u in urls]
    """,
    "dict_get_on_non_db_name": """
        def lookup(cache, keys):
            return [cache.get(k) for k in keys]
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_query_per_iteration(check: CheckCode, code: str) -> None:
    check(code, "ADG007")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_batched_or_unrelated_queries(check: CheckCode, code: str) -> None:
    check(code, "ADG007")
