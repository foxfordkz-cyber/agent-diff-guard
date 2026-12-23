"""The MCP server, driven through the SDK's in-memory client (`mcp.Client(server)`)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, Repo, git

pytest.importorskip("mcp")

from mcp import Client
from mcp.types import CallToolResult

from agent_diff_guard import mcp_server
from agent_diff_guard.models import AuditReport, RuleId
from agent_diff_guard.rule_info import DOES_NOT_REPORT, REPORTS
from agent_diff_guard.rules import RULES

pytestmark = pytest.mark.anyio

PICKLE = "import pickle\n\nx = pickle.loads(b'')\n"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def workspace(tmp_path: Path) -> tuple[Path, Repo, str]:
    """An allowed root holding one repository with a committed base and an uncommitted change."""
    allowed = tmp_path / "allowed"
    repo = Repo(allowed / "repo")
    repo.write({"pyproject.toml": '[project]\nname = "demo"\nversion = "0"\n', "app.py": "x = 1\n"})
    repo.commit()
    base = git(repo.root, "rev-parse", "HEAD").strip()
    repo.write({"app.py": PICKLE})
    return allowed, repo, base


async def call(allowed: Path, tool: str, args: dict[str, Any]) -> CallToolResult:
    async with Client(mcp_server.create_server([allowed])) as client:
        return await client.call_tool(tool, args)


def error_text(result: CallToolResult) -> str:
    assert result.is_error
    return " ".join(getattr(c, "text", "") for c in result.content)


async def test_tools_list(tmp_path: Path) -> None:
    async with Client(mcp_server.create_server([tmp_path])) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == {"scan_diff", "explain_rule", "list_rules"}
    for tool in tools.values():
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.open_world_hint is False
        assert tool.output_schema is not None
        assert set(tool.input_schema.get("properties", {})) == mcp_server.DECLARED_ARGUMENTS[tool.name]
    props = tools["scan_diff"].input_schema["properties"]
    assert tools["scan_diff"].input_schema["required"] == ["repo_path"]
    assert props["diff_text"]["anyOf"][0]["maxLength"] == mcp_server.MAX_DIFF_CHARS


async def test_scan_diff_with_base_ref(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, base = workspace
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert not result.is_error
    report = AuditReport.model_validate(result.structured_content)
    assert [(f.rule_id.value, f.location.path, f.location.start_line) for f in report.findings] == [
        ("ADG010", "app.py", 3)
    ]
    assert report.gate == "fail"


async def test_scan_diff_with_diff_text_and_fail_on(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, _ = workspace
    repo.write({"app.py": "def f(x):\n    try:\n        x()\n    except Exception:\n        pass\n"})
    diff = repo.diff()
    high = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    medium = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff, "fail_on": "medium"})
    assert AuditReport.model_validate(high.structured_content).gate == "warn"
    assert AuditReport.model_validate(medium.structured_content).gate == "fail"


async def test_repo_outside_the_allowed_roots_is_refused(workspace: tuple[Path, Repo, str], tmp_path: Path) -> None:
    allowed, repo, _ = workspace
    outside = Repo(tmp_path / "outside")
    outside.write({"a.py": "x = 1\n"})
    outside.commit()
    for repo_path in (str(outside.root), str(repo.root / ".." / ".." / "outside"), "/"):
        result = await call(allowed, "scan_diff", {"repo_path": repo_path, "base_ref": "HEAD"})
        assert "outside the allowed roots" in error_text(result)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
async def test_symlink_out_of_the_allowed_root_is_refused(workspace: tuple[Path, Repo, str], tmp_path: Path) -> None:
    allowed, _, _ = workspace
    secret = tmp_path / "secret"
    secret.mkdir()
    (allowed / "link").symlink_to(secret, target_is_directory=True)
    result = await call(allowed, "scan_diff", {"repo_path": str(allowed / "link"), "base_ref": "HEAD"})
    assert "outside the allowed roots" in error_text(result)


@pytest.mark.parametrize(
    "ref",
    ["--output=/tmp/pwned", "-p", "main..evil", "a b", "$(touch x)", "`id`", "main;id", "HEAD@{1}", "", "x" * 201],
)
async def test_bad_refs_are_rejected_before_git_runs(
    workspace: tuple[Path, Repo, str], monkeypatch: pytest.MonkeyPatch, ref: str
) -> None:
    allowed, repo, _ = workspace

    def no_git(*args: object, **kwargs: object) -> None:
        raise AssertionError("git must not run")

    monkeypatch.setattr(subprocess, "run", no_git)
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": ref})
    assert result.is_error


async def test_unknown_ref_is_a_tool_error(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, _ = workspace
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": "no-such-branch"})
    assert "git diff failed" in error_text(result)


@pytest.mark.parametrize(
    "args",
    [
        {},  # neither base_ref nor diff_text
        {"base_ref": "HEAD", "diff_text": ""},  # both
        {"base_ref": "HEAD", "fail_on": "info"},
        {"base_ref": "HEAD", "fail_on": "urgent"},
        {"base_ref": None, "diff_text": None},
    ],
)
async def test_argument_validation(workspace: tuple[Path, Repo, str], args: dict[str, Any]) -> None:
    allowed, repo, _ = workspace
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), **args})
    assert result.is_error


async def test_unknown_argument_is_named(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, base = workspace
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base, "cmd": "id"})
    assert "unknown argument(s) for scan_diff: cmd" in error_text(result)


async def test_oversized_diff_is_rejected_by_the_schema(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, _ = workspace
    big = "x" * (mcp_server.MAX_DIFF_CHARS + 1)
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": big})
    assert result.is_error


async def test_not_a_git_work_tree(workspace: tuple[Path, Repo, str]) -> None:
    allowed, _, _ = workspace
    plain = allowed / "plain"
    plain.mkdir()
    result = await call(allowed, "scan_diff", {"repo_path": str(plain), "base_ref": "HEAD"})
    assert "not the root of a git work tree" in error_text(result)


@pytest.mark.parametrize("bad_path", ["../outside.py", "/etc/passwd.py", "a/../../outside.py"])
async def test_diff_paths_cannot_leave_the_repository(
    workspace: tuple[Path, Repo, str], tmp_path: Path, bad_path: str
) -> None:
    allowed, repo, _ = workspace
    (tmp_path / "outside.py").write_text(PICKLE, encoding="utf-8")
    diff = f"--- /dev/null\n+++ b/{bad_path}\n@@ -0,0 +1,3 @@\n" + "".join(f"+{ln}\n" for ln in PICKLE.splitlines())
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    assert "not repository-relative" in error_text(result)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
async def test_symlinked_file_outside_the_repository_is_not_read(
    workspace: tuple[Path, Repo, str], tmp_path: Path
) -> None:
    allowed, repo, _ = workspace
    target = tmp_path / "outside.py"
    target.write_text(PICKLE, encoding="utf-8")
    (repo.root / "linked.py").symlink_to(target)
    diff = "--- /dev/null\n+++ b/linked.py\n@@ -0,0 +1,3 @@\n" + "".join(f"+{ln}\n" for ln in PICKLE.splitlines())
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    report = AuditReport.model_validate(result.structured_content)
    assert report.findings == []
    assert [(p.path, p.message) for p in report.parse_issues] == [("linked.py", "post-image not found")]


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
@pytest.mark.parametrize("link", ["src", "hidden_pkg"])
async def test_symlinked_directory_outside_the_repository_is_not_listed(
    workspace: tuple[Path, Repo, str], tmp_path: Path, link: str
) -> None:
    """Whether an import counts as first-party must not reveal what exists outside the repository."""
    allowed, repo, _ = workspace
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hidden_pkg.py").write_text("", encoding="utf-8")
    (repo.root / link).symlink_to(outside, target_is_directory=True)
    repo.write({"app.py": "import hidden_pkg\n"})
    diff = "--- /dev/null\n+++ b/app.py\n@@ -0,0 +1,1 @@\n+import hidden_pkg\n"
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    report = AuditReport.model_validate(result.structured_content)
    assert [f.rule_id.value for f in report.findings] == ["ADG003"]


def link_directory(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # needs no privilege, unlike a symlink
    else:
        link.symlink_to(target, target_is_directory=True)


async def test_a_nested_link_does_not_reveal_a_directory_outside(
    workspace: tuple[Path, Repo, str], tmp_path: Path
) -> None:
    allowed, repo, _ = workspace
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.py").write_text("", encoding="utf-8")
    (repo.root / "pkg").mkdir()
    link_directory(repo.root / "pkg" / "link", outside)
    repo.write({"app.py": "import pkg\n"})
    diff = "--- /dev/null\n+++ b/app.py\n@@ -0,0 +1,1 @@\n+import pkg\n"
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    report = AuditReport.model_validate(result.structured_content)
    assert [f.rule_id.value for f in report.findings] == ["ADG003"]  # as if `outside` held no Python file


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
async def test_a_link_does_not_reveal_whether_a_file_outside_exists(
    workspace: tuple[Path, Repo, str], tmp_path: Path
) -> None:
    allowed, repo, _ = workspace
    (tmp_path / "outside.txt").write_text("", encoding="utf-8")
    (repo.root / "probe.py").symlink_to(tmp_path / "outside.txt")
    repo.write({"app.py": "import probe\n"})
    diff = "--- /dev/null\n+++ b/app.py\n@@ -0,0 +1,1 @@\n+import probe\n"
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": diff})
    report = AuditReport.model_validate(result.structured_content)
    assert [f.rule_id.value for f in report.findings] == ["ADG003"]


async def test_every_refused_path_gets_the_same_answer(workspace: tuple[Path, Repo, str], tmp_path: Path) -> None:
    """Or the answers would tell which files exist outside the allowed roots."""
    allowed, _, _ = workspace
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "id_rsa").write_text("", encoding="utf-8")
    outside = [tmp_path / "outside", tmp_path / "outside" / "id_rsa", tmp_path / "outside" / "missing"]
    answers = {
        error_text(await call(allowed, "scan_diff", {"repo_path": str(path), "diff_text": ""}))
        for path in [*outside, allowed / "missing", "~no-such-user/x", r"\\127.0.0.1\no-such-share\x"]
    }
    assert len(answers) == 1 and "outside the allowed roots" in answers.pop()


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows signs in to a server to look up a path")
@pytest.mark.parametrize("share", [r"\\127.0.0.1\no-such-share\x", "//127.0.0.1/no-such-share/x"])
async def test_a_windows_share_is_refused_before_it_is_looked_up(
    workspace: tuple[Path, Repo, str], monkeypatch: pytest.MonkeyPatch, share: str
) -> None:
    allowed, _, _ = workspace
    resolve = Path.resolve
    looked_up: list[str] = []

    def spy(self: Path, strict: bool = False) -> Path:
        looked_up.append(str(self))
        return resolve(self, strict)

    monkeypatch.setattr(Path, "resolve", spy)
    assert "outside the allowed roots" in error_text(
        await call(allowed, "scan_diff", {"repo_path": share, "diff_text": ""})
    )
    assert not any("no-such-share" in path for path in looked_up)


def _fsmonitor(repo: Repo, program: str) -> None:
    git(repo.root, "config", "core.fsmonitor", program)


def _hook(repo: Repo, program: str) -> None:
    hook = repo.root / ".git" / "hooks" / "post-index-change"
    hook.parent.mkdir(exist_ok=True)
    hook.write_bytes(Path(program).read_bytes())
    hook.chmod(0o755)
    os.utime(repo.root / "pyproject.toml", (2_000_000_000, 2_000_000_000))  # git refreshes the index


def _clean_filter(repo: Repo, program: str) -> None:
    git(repo.root, "config", "filter.a b.clean", f"sh '{program}'")
    git(repo.root, "config", "filter.a b.required", "true")
    git(repo.root, "config", "filter.p.process", f"sh '{program}'")
    repo.write({".git/info/attributes": '*.py filter=p\napp.py filter="a b"\n', "other.py": "x = 1\n"})


def _partial_clone(repo: Repo, program: str) -> None:
    blob = git(repo.root, "rev-parse", "HEAD:app.py").strip()
    lost = repo.root / ".git" / "objects" / blob[:2] / blob[2:]
    lost.chmod(0o666)
    lost.unlink()
    for key, value in {
        "core.repositoryFormatVersion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.url": "ssh://no-such-host.invalid/x",
        "remote.origin.promisor": "true",
        "core.sshCommand": f"sh '{program}'",
    }.items():
        git(repo.root, "config", key, value)


@pytest.mark.parametrize("plant", [_fsmonitor, _hook, _clean_filter, _partial_clone], ids=lambda f: f.__name__[1:])
async def test_no_program_named_by_the_repository_runs(
    workspace: tuple[Path, Repo, str], tmp_path: Path, plant: Callable[[Repo, str], None]
) -> None:
    allowed, repo, base = workspace
    trace = tmp_path / "ran"
    program = tmp_path / "program.sh"
    program.write_bytes(f"#!/bin/sh\necho ran >> '{trace.as_posix()}'\nexit 1\n".encode())
    program.chmod(0o755)
    plant(repo, program.as_posix())
    trace.unlink(missing_ok=True)
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert not trace.exists()
    if plant is _partial_clone:  # the base version is not on this machine, and it is not fetched
        assert "git diff failed" in error_text(result)
    else:
        findings = AuditReport.model_validate(result.structured_content).findings
        assert [f.rule_id.value for f in findings] == ["ADG010"]


async def test_a_filter_that_cannot_be_overridden_stops_the_scan(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, base = workspace
    git(repo.root, "config", "filter.a=b.clean", "cat")
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert "filter whose name cannot be overridden" in error_text(result)


async def test_git_does_not_share_the_servers_stdin(
    workspace: tuple[Path, Repo, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed, repo, base = workspace
    run = subprocess.run
    seen: list[object] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("stdin"))
        return run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert seen and set(seen) == {subprocess.DEVNULL}


async def test_gitattributes_do_not_hide_findings(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, base = workspace
    repo.write({".gitattributes": "*.py -diff\n"})
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert AuditReport.model_validate(result.structured_content).gate == "fail"


async def test_the_users_git_config_does_not_hide_findings(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, base = workspace
    git(repo.root, "config", "diff.noprefix", "true")
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    assert [f.rule_id.value for f in AuditReport.model_validate(result.structured_content).findings] == ["ADG010"]


async def test_suppressed_findings_are_returned(workspace: tuple[Path, Repo, str]) -> None:
    """An agent that silences a rule does it in plain sight of the client."""
    allowed, repo, base = workspace
    repo.write({"app.py": PICKLE.rstrip("\n") + "  # adg: ignore[ADG010] reason='our own file'\n"})
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "base_ref": base})
    report = AuditReport.model_validate(result.structured_content)
    assert report.findings == [] and report.gate == "pass"
    assert [(s.finding.rule_id.value, s.reason) for s in report.suppressed] == [("ADG010", "our own file")]


async def test_malformed_diff_is_a_tool_error(workspace: tuple[Path, Repo, str]) -> None:
    allowed, repo, _ = workspace
    bad = "--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,5 @@\n+only one line\n"
    result = await call(allowed, "scan_diff", {"repo_path": str(repo.root), "diff_text": bad})
    assert "diff could not be parsed" in error_text(result)


async def test_list_rules(tmp_path: Path) -> None:
    result = await call(tmp_path, "list_rules", {})
    assert result.structured_content is not None
    assert [r["rule_id"] for r in result.structured_content["rules"]] == [r.value for r in RULES]


@pytest.mark.parametrize("rule_id", [r.value for r in RuleId])
async def test_explain_rule(tmp_path: Path, rule_id: str) -> None:
    result = await call(tmp_path, "explain_rule", {"rule_id": rule_id})
    data = result.structured_content
    assert data is not None
    assert data["rule_id"] == rule_id
    assert data["reports"] and data["does_not_report"]
    assert data["help_uri"] == RULES[RuleId(rule_id)].help_uri


async def test_explain_unknown_rule(tmp_path: Path) -> None:
    assert (await call(tmp_path, "explain_rule", {"rule_id": "ADG999"})).is_error


def test_rule_text_matches_the_readme_table() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = {m[0]: (m[2], m[3]) for m in re.findall(r"^\| (ADG\d{3}) \| ([a-z-]+) \| (.+?) \| (.+?) \|$", readme, re.M)}
    assert rows == {r.value: (REPORTS[r], DOES_NOT_REPORT[r]) for r in RuleId}


def test_allowed_roots_from_env() -> None:
    env = {mcp_server.ALLOWED_ROOTS_ENV: os.pathsep.join(["/a", "", "/b"])}
    assert mcp_server.allowed_roots_from_env(env) == [Path("/a"), Path("/b")]
    assert mcp_server.allowed_roots_from_env({}) == []
