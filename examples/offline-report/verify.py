"""Check that report.html says what adg says. Independent of the code that wrote the page.

    python examples/offline-report/verify.py

It shares no code with render.py or build.py. The truth comes from three places: a fresh run of the
installed `adg` command, the files `git apply` writes, and the line numbers `git diff` computes from
those files. The page is parsed as HTML and each finding is rebuilt from what the page shows (text,
marked rows, marked columns), then compared with the JSON finding field by field.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TIMEOUT = 60
SEVERITIES = ("critical", "high", "medium", "low", "info")
VOID = {"meta", "link", "input", "br", "hr", "img", "base", "source", "embed", "area", "col", "track", "wbr"}
FORBIDDEN_TAGS = {"img", "iframe", "object", "embed", "video", "audio", "source", "base", "picture", "svg", "track"}
URL_ATTRS = {"src", "srcset", "href", "action", "formaction", "poster", "data", "background", "ping", "xlink:href"}
NETWORK_JS = r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import(Scripts)?|Worker|RTCPeerConnection)\b"

Json = dict[str, Any]


# ------------------------------------------------------------------ a small DOM


@dataclass
class Node:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[Node | str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(c if isinstance(c, str) else c.text for c in self.children)

    def walk(self) -> Iterator[Node]:
        yield self
        for c in self.children:
            if isinstance(c, Node):
                yield from c.walk()

    def all(self, tag: str = "", cls: str = "", **data: str) -> list[Node]:
        want = {f"data-{k}": v for k, v in data.items()}
        return [
            n
            for n in self.walk()
            if (not tag or n.tag == tag)
            and (not cls or cls in n.attrs.get("class", "").split())
            and want.items() <= n.attrs.items()
        ]

    def one(self, tag: str = "", cls: str = "", **data: str) -> Node:
        found = self.all(tag, cls, **data)
        if len(found) != 1:
            raise PageError(f"expected one <{tag or '*'} class={cls!r} {data}> in <{self.tag}>, found {len(found)}")
        return found[0]


class PageError(ValueError):
    pass


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("#root")
        self.stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = Node(tag, {k: v or "" for k, v in attrs})
        self.stack[-1].children.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        if self.stack[-1].tag != tag:
            raise PageError(f"</{tag}> closes <{self.stack[-1].tag}> at line {self.getpos()[0]}")
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        self.stack[-1].children.append(data)


def parse_page(html: str) -> Node:
    parser = _Parser()
    parser.feed(html)
    parser.close()
    if len(parser.stack) != 1:
        raise PageError(f"<{parser.stack[-1].tag}> is never closed")
    return parser.root


# ------------------------------------------------------------------ the truth


@dataclass(frozen=True)
class Truth:
    raw: str  # stdout of a fresh `adg scan --format json`
    committed: str  # reports/<id>.json
    before: dict[str, list[str]]  # changed files only
    after: dict[str, list[str]]
    removed: dict[str, set[int]]  # before line numbers, from git
    added: dict[str, set[int]]  # after line numbers, from git

    @property
    def report(self) -> Json:
        report: Json = json.loads(self.raw)
        return report


def _run(argv: list[str], cwd: Path, ok: tuple[int, ...] = (0,)) -> str:
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(cwd.parent), "PYTHONUTF8": "1"}
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=TIMEOUT)  # noqa: S603 - fixed argv
    if proc.returncode not in ok:
        raise PageError(f"{' '.join(argv[:3])} exited with {proc.returncode}: {proc.stderr.decode().strip()}")
    return proc.stdout.decode().replace("\r\n", "\n")


def _lines(path: Path) -> list[str]:
    text = path.read_bytes().decode() if path.is_file() else ""
    return text.removesuffix("\n").split("\n") if text else []


def _numbers(start: str, length: str | None) -> range:
    return range(int(start), int(start) + int(length or 1))


def truth_for(here: Path, case_id: str) -> Truth:
    adg = shutil.which("adg", path=str(Path(sys.executable).parent)) or shutil.which("adg")
    if adg is None:
        raise PageError('the adg command is not installed; run pip install -e ".[dev]"')
    case = here / "cases" / case_id
    diff = (case / "change.diff").resolve()
    git = ["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=false"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        shutil.copytree(case / "before", work / "a")
        shutil.copytree(case / "before", work / "b")
        _run([*git, "apply", str(diff)], work / "b")
        raw = _run([adg, "scan", "--diff", str(diff), "--root", ".", "--format", "json"], work / "b", ok=(0, 1))
        compare = ["diff", "--no-index", "--no-renames", "--no-prefix", "--no-color", "--no-ext-diff", "-U0"]
        changes = _run([*git, *compare, "a", "b"], work, ok=(0, 1))
        removed: dict[str, set[int]] = {}
        added: dict[str, set[int]] = {}
        path = ""
        for line in changes.split("\n"):
            if m := re.match(r"diff --git [ab]/(.+) [ab]/\1$", line):  # b/x b/x for a new file
                path = m[1]
                removed[path], added[path] = set(), set()
            elif m := re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line):
                removed[path] |= set(_numbers(m[1], m[2]))
                added[path] |= set(_numbers(m[3], m[4]))
        return Truth(
            raw=raw.removesuffix("\n"),
            committed=(here / "reports" / f"{case_id}.json").read_bytes().decode().removesuffix("\n"),
            before={p: _lines(work / "a" / p) for p in removed},
            after={p: _lines(work / "b" / p) for p in added},
            removed=removed,
            added=added,
        )


# ------------------------------------------------------------------ what the page shows


def _with_backticks(node: Node) -> str:
    return "".join(c if isinstance(c, str) else f"`{c.text}`" for c in node.children)


def _marked_columns(row: Node, ident: str) -> tuple[int, int]:
    """1-based start and exclusive end, in code points, of the text marked for one finding."""
    pos = 0
    covered: list[int] = []
    for piece in row.one("code").children:
        text = piece if isinstance(piece, str) else piece.text
        if isinstance(piece, Node) and ident in piece.attrs.get("data-findings", "").split():
            covered += range(pos, pos + len(text))
        pos += len(text)
    if not covered or covered != list(range(covered[0], covered[-1] + 1)):
        raise PageError(f"{ident}: the marked text is missing or has a gap")
    return covered[0] + 1, covered[-1] + 2


def shown_finding(page: Node, file: Node, article: Node) -> Json:
    """Rebuild a JSON finding from the page. Line numbers come from the marked rows."""
    ident = article.attrs["id"]
    rows = [r for r in file.all("div", "line") if ident in r.attrs.get("data-findings", "").split()]
    if not rows or any(r.attrs["data-side"] != "after" for r in rows):
        raise PageError(f"{ident}: marked rows must exist, on the After side only")
    numbers = [int(r.one("span", "num").text) for r in rows]
    if numbers != list(range(numbers[0], numbers[-1] + 1)):
        raise PageError(f"{ident}: marked rows are not consecutive: {numbers}")
    for i, row in enumerate(rows):  # between its first and last column a span runs through whole lines
        text = row.one("code").text
        if text.strip():
            begin, end = _marked_columns(row, ident)
            if (i > 0 and text[: begin - 1].strip()) or (i < len(rows) - 1 and end != len(text) + 1):
                raise PageError(f"{ident}: line {numbers[i]} is only partly marked")
    parent = next(n for n in file.walk() if any(c is article for c in n.children))
    above = [c for c in parent.children[: [c is article for c in parent.children].index(True)] if isinstance(c, Node)]
    if next((c for c in reversed(above) if c.tag != "article"), None) is not rows[-1]:
        raise PageError(f"{ident}: the note is not directly under its last marked row")
    [index_row] = [r for r in page.all("tr", finding=ident)] or [Node("#none")]
    link = index_row.one("a")
    place = article.one("span", "place").text
    path = file.attrs["data-path"]
    span = f"{numbers[0]}-{numbers[-1]}" if len(numbers) > 1 else str(numbers[0])
    if not (place == link.text == f"{path}:{span}" and link.attrs["href"] == f"#{ident}"):
        raise PageError(f"{ident}: location text {place!r} / {link.text!r} does not match marked rows {path}:{span}")
    severity = article.one("span", "sev")
    in_index = index_row.one("span", "sev")
    if not (severity.text == severity.attrs["data-sev"] == in_index.text == in_index.attrs["data-sev"]):
        raise PageError(f"{ident}: severity differs between the note and the index")
    if index_row.one("td", "rule").text != f"{article.one(cls='rule-id').text} {article.one(cls='rule-name').text}":
        raise PageError(f"{ident}: rule differs between the note and the index")
    return {
        "rule_id": article.one("span", "rule-id").text,
        "rule_name": article.one("span", "rule-name").text,
        "severity": severity.text,
        "confidence": float(article.one("span", "confidence").text),
        "message": _with_backticks(article.one("p", "message")),
        "location": {
            "path": path,
            "start_line": numbers[0],
            "end_line": numbers[-1],
            "start_column": _marked_columns(rows[0], ident)[0],
            "end_column": _marked_columns(rows[-1], ident)[1],
            "snippet": index_row.one("td", "snippet").text or None,
        },
        "fingerprint": article.attrs["data-fingerprint"],
    }


def _check_attributes(article: Node, shown: Json) -> list[str]:
    """The filters work on data attributes, so these must agree with the visible text."""
    loc = shown["location"]
    want = {
        "data-rule": shown["rule_id"],
        "data-severity": shown["severity"],
        "data-path": loc["path"],
        "data-start-line": str(loc["start_line"]),
        "data-end-line": str(loc["end_line"]),
    }
    return [f"{article.attrs['id']}: {k} is {article.attrs.get(k)!r}, the page shows {v!r}"
            for k, v in want.items() if article.attrs.get(k) != v]  # fmt: skip


def check_case(page: Node, case_id: str, truth: Truth) -> list[str]:
    report = truth.report
    section = page.one("section", "case", case=case_id)
    problems = []

    def same(what: str, shown: object, expected: object) -> None:
        if shown != expected:
            problems.append(f"{case_id}: {what}: page has {shown!r}, expected {expected!r}")

    same("reports/ file vs fresh adg run", truth.committed, truth.raw)
    same("embedded JSON", section.one("details", "raw").one("pre").text.removesuffix("\n"), truth.raw)
    overview = page.one("table", "overview").one("tr", case=case_id)
    for where in (section, overview):
        gate = where.one("span", "gate")
        same("gate", (gate.text, gate.attrs["data-gate"]), (report["gate"].upper(), report["gate"]))
    severities = [f["severity"] for f in report["findings"]]
    counts = ", ".join(f"{severities.count(s)} {s}" for s in SEVERITIES if s in severities)
    cell = f"{len(severities)} ({counts})" if counts else "0"
    same("number of findings", next(td.text for td in overview.all("td") if td.all(cls="count")), cell)
    same("files scanned", overview.one("td", "scanned").text, str(len(report["files_scanned"])))
    same("'no findings' note", bool(section.all("p", "none")), not report["findings"])
    issues = [(li.attrs["data-path"], li.one("b").text, li.one("span").text) for li in section.all("li")]
    expected = [(p["path"], p["path"] + (f":{p['line']}" if p["line"] else ""), p["message"])
                for p in report["parse_issues"]]  # fmt: skip
    same("files not analysed", issues, expected)

    files = section.all("div", "file")
    same("changed files", [f.attrs["data-path"] for f in files], sorted(truth.after))
    shown: dict[str, Json] = {}
    for file in files:
        path = file.attrs["data-path"]
        same("file heading", file.one("h3").text, path)
        for side, lines, kind, changed in (
            ("before", truth.before[path], "del", truth.removed[path]),
            ("after", truth.after[path], "add", truth.added[path]),
        ):
            rows = file.all("div", "line", side=side)
            numbers = [(r.one("span", "num").text, r.attrs["data-line"]) for r in rows]
            same(f"{path} {side} line numbers", numbers, [(str(n), str(n)) for n in range(1, len(lines) + 1)])
            same(f"{path} {side} text", [r.one("code").text for r in rows], lines)
            marked = {int(r.attrs["data-line"]) for r in rows if kind in r.attrs["class"].split()}
            same(f"{path} changed lines in {side}", marked, changed)
        for article in file.all("article", "finding"):
            finding = shown_finding(page, file, article)
            problems += _check_attributes(article, finding)
            shown[article.attrs["id"]] = finding
    for mark in (n for n in section.walk() if "data-findings" in n.attrs):
        found = [shown[i]["severity"] for i in mark.attrs["data-findings"].split()]
        same(f"severity colour of <{mark.tag}>", mark.attrs["data-sev"], min(found, key=SEVERITIES.index))
    same("notes outside a file", len(section.all("article")), len(shown))
    order_in_index = [
        r.attrs["data-finding"] for r in page.one("table", "index").all("tr") if "data-finding" in r.attrs
    ]
    rebuilt = [shown[i] for i in order_in_index if i in shown]
    for got, want in zip(rebuilt, report["findings"], strict=False):
        for column in ("start_column", "end_column"):  # optional in the schema; nothing to compare then
            if want["location"][column] is None:
                got["location"][column] = None
        for key in want:
            same(f"{want['rule_id']} at {want['location']['path']}:{want['location']['start_line']}: {key}",
                 got[key], want[key])  # fmt: skip
    same("findings on the page", len(shown), len(report["findings"]))
    same("findings in the index", len(rebuilt), len(report["findings"]))
    return problems


def check_offline(page: Node) -> list[str]:
    """Nothing in the page may load or send anything."""
    problems = [f"<{n.tag}> can load a resource" for n in page.walk() if n.tag in FORBIDDEN_TAGS]
    ids = [n.attrs["id"] for n in page.walk() if "id" in n.attrs]
    problems += [f"id {i!r} is used twice" for i in {i for i in ids if ids.count(i) > 1}]
    for n in page.walk():
        for name, value in n.attrs.items():
            if name.startswith("on") or name == "style":
                problems.append(f"<{n.tag} {name}>: inline code is blocked by the CSP")
            if name in URL_ATTRS and value != "data:," and not (value.startswith("#") and value[1:] in ids):
                problems.append(f"<{n.tag} {name}={value!r}> is not a link inside this page")
        if n.attrs.get("http-equiv", "").lower() == "refresh":
            problems.append("the page redirects")
    css, js = page.one("style").text, page.one("script").text
    if re.search(r"url\(|@import|image-set\(|src\(", css, re.IGNORECASE):
        problems.append("the style sheet loads a resource")
    if m := re.search(NETWORK_JS, js):
        problems.append(f"the script uses {m[0]}")
    policies = [n.attrs["content"] for n in page.all("meta") if n.attrs.get("http-equiv") == "Content-Security-Policy"]

    def digest(text: str) -> str:
        return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"

    expected = (
        f"default-src 'none'; style-src {digest(css)}; script-src {digest(js)}; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )
    if policies != [expected]:
        problems.append(f"Content-Security-Policy is {policies}, expected {expected!r}")
    return problems


def check_page(html: str, truths: dict[str, Truth]) -> list[str]:
    """Every way in which `html` differs from the truth. Empty means it matches."""
    try:
        page = parse_page(html)
        problems = check_offline(page)
        ids = [s.attrs["data-case"] for s in page.all("section", "case")]
        if ids != list(truths):
            problems.append(f"page has cases {ids}, expected {list(truths)}")
        for case_id, truth in truths.items():
            try:
                problems += check_case(page, case_id, truth)
            except (KeyError, ValueError) as exc:  # PageError, or an attribute or number that is not there
                problems.append(f"{case_id}: {exc!r}")
        reports = [t.report for t in truths.values()]
        tools = ", ".join(sorted({f"{r['tool']['name']} {r['tool']['version']}" for r in reports}))
        if page.one("span", "tool").text != tools:
            problems.append(f"tool is {page.one('span', 'tool').text!r}, expected {tools!r}")
        fail_on = ", ".join(sorted({r["fail_on"] for r in reports}))
        if page.one("code", "fail-on").text != fail_on:
            problems.append(f"fail_on is {page.one('code', 'fail-on').text!r}, expected {fail_on!r}")
        total = sum(len(r["findings"]) for r in reports)
        if len(page.all("article")) != total or len([r for r in page.all("tr") if "data-finding" in r.attrs]) != total:
            problems.append(f"the page does not show exactly {total} findings")
    except (KeyError, ValueError) as exc:
        return [repr(exc)]
    return problems


def truths_for(here: Path) -> dict[str, Truth]:
    config = json.loads((here / "cases.json").read_text(encoding="utf-8"))
    return {c["id"]: truth_for(here, c["id"]) for c in config["cases"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--page", type=Path, default=HERE / "report.html")
    args = parser.parse_args(argv)
    try:
        truths = truths_for(HERE)
        problems = check_page(args.page.read_bytes().decode(), truths)
    except (PageError, OSError, subprocess.TimeoutExpired) as exc:
        problems = [str(exc)]
        truths = {}
    for case_id, truth in truths.items():
        report = truth.report
        print(f"{case_id}: gate {report['gate']}, {len(report['findings'])} finding(s)")
        for f in report["findings"]:
            loc = f["location"]
            print(f"  {f['rule_id']} {f['severity']:<6} {loc['path']}:{loc['start_line']}:{loc['start_column']}"
                  f" to {loc['end_line']}:{loc['end_column']}")  # fmt: skip
        for path in truth.after:
            print(f"  {path}: {len(truth.before[path])} lines before, {len(truth.after[path])} after")
    for p in problems:
        print(f"MISMATCH {p}", file=sys.stderr)
    print("verify: " + (f"{len(problems)} problem(s)" if problems else "the page matches a fresh adg run"))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
