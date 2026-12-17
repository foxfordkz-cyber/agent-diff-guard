from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

import pytest

from agent_diff_guard.diff_parser import DiffParseError
from agent_diff_guard.engine import NO_MANIFEST_NOTE, scan
from agent_diff_guard.models import Severity
from agent_diff_guard.rules import ALL_RULES, RuleContext, RuleHit, get_rule, select_rules
from agent_diff_guard.sources import InMemorySource
from tests.helpers import added_file_diff

BEFORE = """\
import requests


def old(url):
    return requests.get(url)


def new(url):
    return url
"""
AFTER = BEFORE.replace("    return url\n", "    return requests.post(url)\n")
MODIFY_DIFF = """\
diff --git a/app/client.py b/app/client.py
--- a/app/client.py
+++ b/app/client.py
@@ -8,2 +8,2 @@ def old(url):
 def new(url):
-    return url
+    return requests.post(url)
"""
MANIFEST = '[project]\nname = "x"\ndependencies = ["requests"]\n'


def test_only_reports_issues_on_added_lines() -> None:
    result = scan(MODIFY_DIFF, InMemorySource({"app/client.py": AFTER, "pyproject.toml": MANIFEST}))
    assert [(f.rule_id, f.line) for f in result.findings] == [("ADG008", 9)]
    finding = result.findings[0]
    assert finding.col == 12
    assert finding.snippet == "return requests.post(url)"
    assert finding.severity is Severity.MEDIUM
    assert result.files_scanned == 1


def test_scope_node_spanning_added_lines_counts() -> None:
    code = "try:\n    run()\nexcept Exception:\n    pass\n"
    diff = (
        "--- a/m.py\n+++ b/m.py\n@@ -1,4 +1,4 @@\n try:\n     run()\n"
        " except Exception:\n-    log()\n+    pass\n"
    )
    result = scan(diff, InMemorySource({"m.py": code}), rules=select_rules(["ADG001"]))
    assert [(f.rule_id, f.line) for f in result.findings] == [("ADG001", 3)]


def test_findings_sorted_by_severity_then_location() -> None:
    code = (
        "import pickle\n\ndef f(x=[]):\n    return pickle.loads(x)\n\n"
        'TOKEN = "a8Fq2Lz9Wv4Rk7Tb1Nc6"\n'
    )
    result = scan(added_file_diff("m.py", code), InMemorySource({"m.py": code}))
    assert [(f.severity.value, f.rule_id) for f in result.findings] == [
        ("critical", "ADG010"),
        ("critical", "ADG006"),
        ("low", "ADG009"),
    ]
    assert [f.line for f in result.findings[:2]] == [4, 6]


def test_parse_issues_do_not_stop_the_scan() -> None:
    good = "def f(x={}):\n    return x\n"
    diff = (
        added_file_diff("bad.py", "def broken(:\n")
        + added_file_diff("good.py", good)
        + added_file_diff("gone.py", "x = 1\n")
    )
    result = scan(diff, InMemorySource({"bad.py": "def broken(:\n", "good.py": good}))
    assert [f.path for f in result.findings] == ["good.py"]
    issues = {(i.path, i.line, i.message.split(":")[0]) for i in result.parse_issues}
    assert issues == {("bad.py", 1, "syntax error"), ("gone.py", None, "file not found")}
    assert result.files_scanned == 1


def test_skips_deleted_non_python_and_stub_files() -> None:
    diff = (
        "diff --git a/old.py b/old.py\ndeleted file mode 100644\n--- a/old.py\n+++ /dev/null\n"
        "@@ -1 +0,0 @@\n-x = eval(y)\n"
        + added_file_diff("notes.md", "eval(x)\n")
        + added_file_diff("types.pyi", "def f(x=[]): ...\n")
    )
    result = scan(
        diff, InMemorySource({"notes.md": "eval(x)\n", "types.pyi": "def f(x=[]): ...\n"})
    )
    assert result.findings == ()
    assert result.parse_issues == ()
    assert result.files_scanned == 0


class _Exploding:
    id: ClassVar[str] = "ADG999"
    name: ClassVar[str] = "exploding"
    severity: ClassVar[Severity] = Severity.LOW
    description: ClassVar[str] = "always raises"

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        raise RuntimeError("boom")
        yield RuleHit(ctx.module, "unreachable")


class _Duplicating:
    id: ClassVar[str] = "ADG998"
    name: ClassVar[str] = "duplicating"
    severity: ClassVar[Severity] = Severity.LOW
    description: ClassVar[str] = "reports every node of line 1 twice"

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for node in ast.walk(ctx.module):
            if getattr(node, "lineno", None) == 1:
                yield RuleHit(node, "dup")


def test_rule_errors_become_parse_issues_and_hits_are_deduplicated() -> None:
    code = "x = [1, 2]\n"
    result = scan(
        added_file_diff("m.py", code),
        InMemorySource({"m.py": code}),
        rules=[_Exploding(), _Duplicating()],
    )
    assert [(f.rule_id, f.line) for f in result.findings] == [("ADG998", 1)]
    assert [i.message for i in result.parse_issues] == [
        "ADG999 internal error: RuntimeError('boom')"
    ]


def test_no_manifest_note_only_when_adg003_runs() -> None:
    code = "import made_up_package\n"
    source = InMemorySource({"m.py": code})
    diff = added_file_diff("m.py", code)
    assert scan(diff, source).notes == (NO_MANIFEST_NOTE,)
    assert scan(diff, source, rules=select_rules(ignore=["hallucinated-import"])).notes == ()


def test_malformed_diff_raises() -> None:
    with pytest.raises(DiffParseError):
        scan("@@ -1 +1 @@\n+x\n", InMemorySource({}))


def test_registry() -> None:
    assert [r.id for r in ALL_RULES] == [f"ADG{n:03d}" for n in range(1, 13)]
    assert len({r.name for r in ALL_RULES}) == 12
    assert get_rule("adg004") is get_rule("sql-injection")
    with pytest.raises(KeyError):
        get_rule("ADG404")
    assert [r.id for r in select_rules(["ADG002", "ssrf"], ignore=["ADG002"])] == ["ADG005"]
