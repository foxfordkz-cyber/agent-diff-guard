"""Test helpers shared by the fixtures in ``conftest.py`` and individual test modules."""

from __future__ import annotations

from collections.abc import Callable

from agent_diff_guard.models import Finding

DEFAULT_MANIFEST = """\
[project]
name = "demo-app"
dependencies = ["requests>=2", "httpx", "PyYAML", "sqlalchemy", "django", "openai",
                "anthropic", "google-generativeai", "fastapi", "flask", "torch"]
"""
HIT_MARKER = "# hit"

ScanCode = Callable[..., list[Finding]]
CheckCode = Callable[..., None]


def added_file_diff(path: str, text: str) -> str:
    """Unified diff that creates ``path`` with ``text``: every line is an added line."""
    lines = text.splitlines()
    body = "".join(f"+{line}\n" for line in lines)
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n{body}"
    )
