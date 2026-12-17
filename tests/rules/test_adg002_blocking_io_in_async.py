from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "time_sleep": """
        import time

        async def tick() -> None:
            time.sleep(1)  # hit
    """,
    "requests_get_via_alias": """
        import requests as rq

        async def fetch(url: str) -> bytes:
            return rq.get(url, timeout=5).content  # hit
    """,
    "session_method": """
        import requests

        session = requests.Session()

        async def fetch(url: str) -> int:
            return session.post(url, timeout=5).status_code  # hit
    """,
    "open_and_path_io": """
        import subprocess
        from pathlib import Path

        async def dump(path: Path, data: str) -> None:
            with open(path, "w") as fh:  # hit
                fh.write(data)
            path.write_text(data)  # hit
            subprocess.run(["sync"], check=True)  # hit
    """,
}

NEGATIVE = {
    "awaited_async_client": """
        import asyncio
        import httpx

        async def fetch(url: str) -> int:
            async with httpx.AsyncClient() as client:
                response = await client.get(url)
            await asyncio.sleep(1)
            return response.status_code
    """,
    "to_thread_passes_function": """
        import asyncio
        import requests

        async def fetch(url: str) -> int:
            response = await asyncio.to_thread(requests.get, url, timeout=5)
            return response.status_code
    """,
    "nested_sync_helper": """
        import time

        async def outer() -> int:
            def helper() -> int:
                time.sleep(0)
                return 1

            return await run(helper)
    """,
    "sync_function": """
        import time

        def tick() -> None:
            time.sleep(1)
    """,
    "open_shadowed_by_import": """
        from aiofiles import open

        async def read(path: str) -> str:
            async with open(path) as fh:
                return await fh.read()
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_blocking_calls(check: CheckCode, code: str) -> None:
    check(code, "ADG002")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_non_blocking_patterns(check: CheckCode, code: str) -> None:
    check(code, "ADG002")
