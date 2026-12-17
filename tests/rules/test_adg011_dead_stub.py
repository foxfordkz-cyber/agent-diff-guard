from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "pass_body": """
        def charge(order) -> None:  # hit
            pass
    """,
    "docstring_then_ellipsis": """
        async def sync_inventory() -> None:  # hit
            \"\"\"Sync stock levels with the warehouse.\"\"\"
            ...
    """,
    "raise_not_implemented": """
        class Exporter:
            def export(self, rows):  # hit
                raise NotImplementedError("TODO")
    """,
    "concrete_subclass_of_abc": """
        from abc import ABC, abstractmethod

        class Base(ABC):
            @abstractmethod
            def run(self) -> None: ...

        class Job(Base):
            def run(self) -> None:  # hit
                pass
    """,
}

NEGATIVE = {
    "abstractmethod": """
        import abc

        class Base:
            @abc.abstractmethod
            def run(self) -> None:
                raise NotImplementedError
    """,
    "protocol_method": """
        from typing import Protocol

        class Store(Protocol):
            def get(self, key: str) -> bytes: ...
    """,
    "overload": """
        from typing import overload

        @overload
        def parse(x: int) -> int: ...
        @overload
        def parse(x: str) -> str: ...
        def parse(x):
            return x
    """,
    "abcmeta_and_type_checking": """
        from abc import ABCMeta
        from typing import TYPE_CHECKING

        class Plugin(metaclass=ABCMeta):
            def load(self) -> None:
                pass

        if TYPE_CHECKING:
            def helper() -> None: ...
    """,
    "real_body_or_docstring_only": """
        def total(xs):
            return sum(xs)

        def documented():
            \"\"\"Intentionally empty hook; subclasses may override.\"\"\"
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_placeholder_bodies(check: CheckCode, code: str) -> None:
    check(code, "ADG011")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_interfaces_and_real_bodies(check: CheckCode, code: str) -> None:
    check(code, "ADG011")
