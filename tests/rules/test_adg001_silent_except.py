from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "bare_except_pass": """
        try:
            load()
        except:  # hit
            pass
    """,
    "exception_pass": """
        try:
            load()
        except Exception:  # hit
            pass
    """,
    "tuple_with_base_exception_continue": """
        for item in items:
            try:
                handle(item)
            except (ValueError, BaseException):  # hit
                continue
    """,
    "docstring_only_body": """
        try:
            load()
        except Exception as exc:  # hit
            "ignored on purpose"
    """,
}

NEGATIVE = {
    "narrow_exception": """
        try:
            value = int(raw)
        except ValueError:
            pass
    """,
    "logged": """
        try:
            load()
        except Exception:
            logger.exception("load failed")
    """,
    "re_raised": """
        try:
            load()
        except Exception:
            cleanup()
            raise
    """,
    "returns_fallback": """
        def read() -> str:
            try:
                return load()
            except Exception:
                return ""
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_silent_broad_except(check: CheckCode, code: str) -> None:
    check(code, "ADG001")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_handled_or_narrow_except(check: CheckCode, code: str) -> None:
    check(code, "ADG001")
