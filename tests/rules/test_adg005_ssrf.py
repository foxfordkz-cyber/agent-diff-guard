from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "flask_request_args": """
        import requests
        from flask import request

        def proxy():
            url = request.args.get("url")
            return requests.get(url, timeout=5).text  # hit
    """,
    "fastapi_route_param_in_fstring_host": """
        import httpx

        @app.get("/fetch")
        async def fetch(host: str):
            async with httpx.AsyncClient() as client:
                return (await client.get(f"https://{host}/status")).json()  # hit
    """,
    "urlopen_with_concatenation": """
        from urllib.request import urlopen
        from flask import request

        def preview():
            target = "http://" + request.form["target"]
            return urlopen(target, timeout=3).read()  # hit
    """,
}

NEGATIVE = {
    "fixed_host_tainted_path": """
        import requests
        from flask import request

        def user(user_id: str):
            uid = request.args["id"]
            return requests.get(f"https://api.example.com/users/{uid}", timeout=5)
    """,
    "module_constant_base": """
        import requests
        from flask import request

        BASE_URL = "https://api.example.com/"

        def search():
            return requests.get(BASE_URL + request.args["q"], timeout=5)
    """,
    "untainted_url": """
        import requests

        def ping(url: str):
            return requests.get(url, timeout=5)
    """,
    "depends_parameter": """
        import httpx

        @router.post("/hook")
        async def hook(settings=Depends(get_settings)):
            async with httpx.AsyncClient() as client:
                return await client.post(settings.webhook_url)
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_request_controlled_hosts(check: CheckCode, code: str) -> None:
    check(code, "ADG005")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_pinned_or_untainted_urls(check: CheckCode, code: str) -> None:
    check(code, "ADG005")
