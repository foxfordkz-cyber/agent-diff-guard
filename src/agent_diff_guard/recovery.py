"""Parse a Python file that CPython's `ast` rejects, so the rest of the file can still be checked.

`ast.parse` stops at the first syntax error: a half-written line, a missing colon, or syntax newer
than the running interpreter (`type X = ...` on 3.11). Agent PRs contain such files, and before
this module every rule went blind on the whole file.

Recovery never changes what the rules see on a file that parses: :func:`parse` calls
`ast.parse` first and returns its tree untouched. Only when that raises does it loop:

1. take the line CPython reports;
2. ask tree-sitter-python which statement starts on that line. If tree-sitter parses that
   statement without error (newer syntax), its whole extent is removed, so a multi-line statement
   goes as one unit. Otherwise only the reported line is replaced;
3. replace those lines with neutral code that keeps the block structure and the line count:
   ``pass``; ``if True:`` when the next line is indented deeper; ``def name():`` /
   ``async def name():`` / ``class Name:`` for a broken header whose name tree-sitter located;
   ``except ():`` (catches nothing) / ``elif False:`` for a broken clause;
4. parse again.

tree-sitter is only used to locate statements and names. The rules still run on CPython's `ast`,
with every line number and column of the lines that were kept unchanged. The engine drops any
hit whose span touches a replaced line, because the replacement may have changed what the
enclosing node means (a handler whose only logging line was replaced looks silent).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tree_sitter import Node, Parser

_NEWLINE = re.compile(r"\r\n|\r|\n")  # the line endings CPython's tokenizer counts
_HEADER = re.compile(r"(?P<async>async\s+)?(?P<kw>def|class)\s+(?P<name>[A-Za-z_]\w*)")


@dataclass(frozen=True)
class Recovered:
    tree: ast.Module
    replaced: frozenset[int]  # 1-based lines whose text was replaced
    error_line: int | None  # where CPython reported the first syntax error
    error_msg: str


@cache
def _parser() -> Parser | None:
    try:
        import tree_sitter_python
        from tree_sitter import Language, Parser
    except ImportError:  # recovery is optional: without it a broken file is a parse issue, as before
        return None
    return Parser(Language(tree_sitter_python.language()))


def available() -> bool:
    return _parser() is not None


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


def _statement_at(root: Node, row: int) -> Node | None:
    """The outermost statement node that starts on `row` (0-based)."""
    best: Node | None = None
    for n in _walk(root):
        if n.start_point.row != row:
            continue
        is_statement = n.type.endswith(("_statement", "_definition", "_clause")) or n.type == "decorated_definition"
        if is_statement and (best is None or n.end_byte - n.start_byte > best.end_byte - best.start_byte):
            best = n
    return best


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _replacement(node: Node | None, lines: list[str], row: int, end: int) -> str:
    indent = _indent(lines[row])
    following = next((ln for ln in lines[end + 1 :] if ln.strip() and not ln.lstrip().startswith("#")), "")
    opens_block = len(_indent(following)) > len(indent)
    if not opens_block:
        return f"{indent}pass"
    if node is not None:
        name = node.child_by_field_name("name")
        if name is not None and name.start_point.row == row and name.text:
            ident = name.text.decode()
            if node.type == "function_definition":
                is_async = any(c.type == "async" for c in node.children)
                return f"{indent}{'async ' if is_async else ''}def {ident}():"
            if node.type == "class_definition":
                return f"{indent}class {ident}:"
        if node.type in ("except_clause", "except_group_clause"):
            return f"{indent}except ():"
        if node.type == "elif_clause":
            return f"{indent}elif False:"
    # tree-sitter often cannot place a header with a missing colon or an unclosed parenthesis;
    # the keyword and name at the start of the line are still unambiguous
    header = _HEADER.match(lines[row].lstrip())
    if header:
        keyword = "class" if header["kw"] == "class" else f"{header['async'] or ''}def"
        return f"{indent}{keyword} {header['name']}" + (":" if keyword == "class" else "():")
    return f"{indent}if True:"


def parse(text: str, filename: str = "<unknown>") -> tuple[ast.Module, Recovered | None]:
    """`ast.parse(text)`; on a syntax error, a recovered tree. Raises SyntaxError if the file
    cannot be recovered (tree-sitter missing, or the same line keeps failing)."""
    try:
        return ast.parse(text, filename=filename), None
    except SyntaxError as exc:
        parser = _parser()
        if parser is None:
            raise
        first = error = exc  # `exc` is unbound after the except block
    lines = _NEWLINE.split(text)
    n_lines = len(lines) - 1 if lines[-1] == "" else len(lines)  # a final newline ends a line, not starts one
    replaced: set[int] = set()
    attempted: set[int] = set()  # bounds the loop: each pass must fail on a line not tried before
    while True:
        row = (error.lineno or 1) - 1
        if row in attempted or not 0 <= row < len(lines):
            raise first  # no progress: give up rather than guess
        attempted.add(row)
        source = "\n".join(lines)
        node = _statement_at(parser.parse(source.encode()).root_node, row)
        end = row
        if node is not None and not node.has_error:  # well-formed for tree-sitter: newer syntax
            body = next((c for c in node.children if c.type == "block"), None)
            # a compound statement or clause loses only its header, so its body is still checked
            end = body.start_point.row - 1 if body is not None and body.start_point.row > row else node.end_point.row
        if error.msg.startswith("unterminated triple-quoted string"):
            end = len(lines) - 1  # everything after the opening quotes may be string content
        end = min(end, len(lines) - 1)
        new_first = _replacement(node, lines, row, end)
        for r in range(row, end + 1):
            if r < n_lines:
                replaced.add(r)
            lines[r] = ""
        lines[row] = new_first
        try:
            tree = ast.parse("\n".join(lines), filename=filename)
        except SyntaxError as exc:
            error = exc
            continue
        return tree, Recovered(tree, frozenset(r + 1 for r in replaced), first.lineno, first.msg)
