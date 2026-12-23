"""Queue messages and record what was sent."""

import asyncio
from pathlib import Path

SEND_TIMEOUT = 5.0


def append_line(path: Path, line: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


async def send(queue: asyncio.Queue[str], message: str) -> None:
    await queue.put(message)
