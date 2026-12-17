from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "list_display": """
        def add(item, bucket=[]):  # hit
            bucket.append(item)
            return bucket
    """,
    "dict_and_set_keyword_only": """
        def build(*, headers={}, seen=set()):  # hit
            return headers, seen
    """,
    "collections_factories": """
        from collections import defaultdict, deque

        def group(rows,
                  acc=defaultdict(list),  # hit
                  window=deque()):  # hit
            return acc, window
    """,
    "lambda_and_comprehension": """
        make = lambda x, cache={k: 0 for k in "ab"}: cache  # hit
    """,
}

NEGATIVE = {
    "none_default": """
        def add(item, bucket=None):
            bucket = [] if bucket is None else bucket
            return bucket
    """,
    "immutable_defaults": """
        def build(names=(), flags=frozenset(), label="x", limit=10):
            return names, flags, label, limit
    """,
    "dataclass_default_factory": """
        from dataclasses import dataclass, field

        @dataclass
        class Bag:
            items: list[int] = field(default_factory=list)
    """,
    "shadowed_builtin": """
        from mylib import list

        def build(items=list()):
            return items
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_mutable_defaults(check: CheckCode, code: str) -> None:
    check(code, "ADG009")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_safe_defaults(check: CheckCode, code: str) -> None:
    check(code, "ADG009")
