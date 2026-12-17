from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "requests_without_timeout": """
        import requests

        def ping(url: str) -> int:
            return requests.get(url).status_code  # hit
    """,
    "session_post_without_timeout": """
        import requests

        http = requests.Session()

        def send(url: str, body: dict) -> None:
            http.post(url, json=body)  # hit
    """,
    "httpx_timeout_none": """
        import httpx

        client = httpx.AsyncClient(timeout=None)  # hit
    """,
    "urlopen_without_timeout": """
        from urllib.request import urlopen

        def read(url: str) -> bytes:
            return urlopen(url).read()  # hit
    """,
}

NEGATIVE = {
    "requests_with_timeout": """
        import requests

        def ping(url: str) -> int:
            return requests.get(url, timeout=(3, 10)).status_code
    """,
    "kwargs_may_carry_timeout": """
        import requests

        def ping(url: str, **options) -> int:
            return requests.get(url, **options).status_code
    """,
    "httpx_default_timeout": """
        import httpx

        def ping(url: str) -> int:
            return httpx.get(url).status_code
    """,
    "urlopen_positional_timeout": """
        import urllib.request

        def read(url: str) -> bytes:
            return urllib.request.urlopen(url, None, 10).read()
    """,
    "dict_get_is_not_http": """
        def lookup(mapping: dict, key: str) -> str:
            return mapping.get(key)
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_unbounded_http_calls(check: CheckCode, code: str) -> None:
    check(code, "ADG008")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_bounded_http_calls(check: CheckCode, code: str) -> None:
    check(code, "ADG008")
