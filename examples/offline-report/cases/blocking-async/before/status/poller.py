"""Wait for a build job to finish."""

import asyncio
from pathlib import Path

ATTEMPTS = 5


async def read_state(job_dir: Path) -> str:
    state = await asyncio.to_thread((job_dir / "state").read_text, encoding="utf-8")
    return state.strip()


async def wait_for_job(job_dir: Path) -> str:
    for attempt in range(ATTEMPTS):
        state = await read_state(job_dir)
        if state != "running":
            return state
        await asyncio.sleep(2**attempt)
    return "timeout"
