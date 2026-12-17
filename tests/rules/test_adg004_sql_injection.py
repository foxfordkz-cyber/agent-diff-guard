from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "fstring_execute": """
        def find(cursor, name: str):
            cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")  # hit
    """,
    "percent_format_via_variable": """
        def find(cursor, user_id: str):
            query = "SELECT * FROM orders WHERE user_id = %s" % user_id
            return cursor.execute(query)  # hit
    """,
    "concat_in_sqlalchemy_text": """
        from sqlalchemy import text

        def find(session, column: str):
            return session.execute(text("SELECT " + column + " FROM t"))  # hit
    """,
    "format_method_and_raw": """
        def find(Model, order: str):
            return Model.objects.raw("SELECT * FROM t ORDER BY {}".format(order))  # hit
    """,
    "keyword_argument_and_pandas": """
        import pandas as pd

        def load(conn, table: str):
            return pd.read_sql(sql=f"SELECT * FROM {table}", con=conn)  # hit
    """,
}

NEGATIVE = {
    "parameterised": """
        def find(cursor, name: str):
            cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    """,
    "constant_fstring": """
        TABLE = "users"

        def count(cursor):
            cursor.execute(f"SELECT count(*) FROM users")
    """,
    "bound_sqlalchemy_params": """
        from sqlalchemy import text

        def find(session, name: str):
            return session.execute(text("SELECT * FROM t WHERE name = :n"), {"n": name})
    """,
    "fstring_in_non_sql_call": """
        def greet(logger, name: str):
            logger.info(f"hello {name}")
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_dynamic_sql(check: CheckCode, code: str) -> None:
    check(code, "ADG004")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_parameterised_or_constant_sql(check: CheckCode, code: str) -> None:
    check(code, "ADG004")
