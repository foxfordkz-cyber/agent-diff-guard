"""Polls feeds and stamps the digest. Synthetic: `fetch` never opens a socket."""

import asyncio
import subprocess


class FeedError(Exception):
    """A feed that answered with an error."""


def revision() -> str:
    """The commit the digest was built from."""
    done = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return done.stdout.strip()


async def fetch(name: str) -> str:
    await asyncio.sleep(0)  # stands in for the HTTP request
    if name == "broken":
        raise FeedError(f"{name}: 503")
    return f"{name}: ok"


async def poll(names: list[str]) -> list[str]:
    return [await fetch(name) for name in names]
