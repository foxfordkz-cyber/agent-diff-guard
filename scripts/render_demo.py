"""Draw the real output of `adg demo` as docs/demo.svg, the picture in the README.

Usage: python scripts/render_demo.py [--check]

--check writes nothing and exits 1 when the picture is not what `adg demo` prints today.
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
import textwrap
from html import escape
from pathlib import Path

from agent_diff_guard.cli import main as adg

PICTURE = Path(__file__).resolve().parents[1] / "docs" / "demo.svg"
COLUMNS = 98
CHAR, LINE, SIZE, PAD = 8.4, 20, 14, 20  # pixels
# Its own dark background, so it reads the same on a light and on a dark page. Contrast on #1d1b26 is above 7:1.
STYLE = """
rect { fill: #1d1b26; stroke: #5b5670; }
text { fill: #e9e4dc; font: 14px ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace; }
.added { fill: #a9c7ff; }
.high { fill: #ff9d85; }
.medium { fill: #f3c969; }
.dim { fill: #b5afc4; }
"""


def output() -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        adg(["demo"])
    return out.getvalue()


def rows(text: str) -> list[tuple[str, str]]:
    """(class, line) for each row of the terminal, with long lines wrapped between words."""
    out = [("dim", "$ adg demo")]
    for line in text.splitlines():
        found = re.match(r"\S+:\d+  ADG\d{3} (high|medium) ", line)
        style = found[1] if found else "added" if re.match(r" *\d+ \+ ", line) else ""
        if len(line) <= COLUMNS:
            out.append((style, line))
            continue
        first, *rest = textwrap.wrap(line, COLUMNS, subsequent_indent="    ", break_on_hyphens=False)
        out += [(style, first), *((style, more) for more in rest)]
    return out


def svg(text: str) -> str:
    lines = rows(text)
    width, height = round(COLUMNS * CHAR + 2 * PAD), len(lines) * LINE + 2 * PAD
    body = []
    for i, (style, line) in enumerate(lines):
        attributes = f' class="{style}"' if style else ""
        if line:
            y = PAD + SIZE + i * LINE
            body.append(f'<text x="{PAD}" y="{y}" xml:space="preserve"{attributes}>{escape(line, quote=False)}</text>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">\n'
        f"<title>Output of adg demo</title>\n<style>{STYLE}</style>\n"
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="8"/>\n' + "\n".join(body) + "\n</svg>\n"
    )


def main() -> int:
    picture = svg(output())
    if "--check" not in sys.argv[1:]:
        PICTURE.write_text(picture, encoding="utf-8", newline="\n")
    elif not PICTURE.is_file() or PICTURE.read_text(encoding="utf-8") != picture:
        print("docs/demo.svg is not what `adg demo` prints: run python scripts/render_demo.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
