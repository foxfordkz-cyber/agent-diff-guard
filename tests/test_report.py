"""The contract: model validation, the committed JSON Schema, SARIF shape and help links."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import ROOT, Repo, ScanChange
from pydantic import ValidationError

from agent_diff_guard.engine import MemorySource, scan
from agent_diff_guard.models import AuditReport, Finding, Gate, ParseIssue, RuleId, Severity, SourceSpan, ToolInfo
from agent_diff_guard.sarif import to_sarif


@pytest.mark.parametrize("path", ["/etc/passwd", "../x.py", "a/../../x.py", "a\\b.py", ""])
def test_paths_must_be_repo_relative_posix(path: str) -> None:
    with pytest.raises(ValidationError):
        SourceSpan(path=path, start_line=1, end_line=1)


def test_gate_cannot_claim_less_than_fail_for_an_unread_python_file() -> None:
    def report(path: str, scanned: list[str], gate: Gate) -> AuditReport:
        issue = ParseIssue(path=path, message="m")
        return AuditReport(
            tool=ToolInfo(version="0"), files_scanned=scanned, findings=[], parse_issues=[issue], gate=gate
        )

    report("a.py", [], "fail")
    report("a.py", ["a.py"], "warn")  # analysed in part
    report("pyproject.toml", [], "warn")
    with pytest.raises(ValidationError, match="inconsistent"):
        report("a.py", [], "warn")


def test_gate_cannot_claim_pass_with_a_blocking_finding() -> None:
    finding = Finding(
        rule_id=RuleId.SQL_INJECTION,
        rule_name="sql-injection-string-built-query",
        severity=Severity.HIGH,
        confidence=0.6,
        message="m",
        location=SourceSpan(path="a.py", start_line=1, end_line=1),
        fingerprint="0" * 32,
    )
    with pytest.raises(ValidationError, match="inconsistent"):
        AuditReport(tool=ToolInfo(version="0"), files_scanned=["a.py"], findings=[finding], gate="pass")
    ok = AuditReport(tool=ToolInfo(version="0"), files_scanned=["a.py"], findings=[finding], gate="fail")
    assert AuditReport.model_validate_json(ok.model_dump_json()) == ok


def test_committed_json_schema_matches_the_model() -> None:
    committed = json.loads((ROOT / "schemas" / "audit_report.schema.json").read_text(encoding="utf-8"))
    assert committed == AuditReport.model_json_schema(mode="serialization")


def test_sarif_shape(scan_change: ScanChange) -> None:
    report = scan_change({"m.py": "import pickle\n\ndef f(b):\n    return pickle.loads(b)\n", "bad.py": "def (\n"})
    sarif = to_sarif(report)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "ADG010"
    assert rule["properties"]["security-severity"] == "9.3"
    assert "external/cwe/cwe-502" in rule["properties"]["tags"]
    [result] = run["results"]
    assert result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert result["partialFingerprints"]["agentDiffGuard/v1"] == report.findings[0].fingerprint
    [note] = run["invocations"][0]["toolExecutionNotifications"]
    assert note["message"]["text"].startswith("bad.py: syntax error")


def test_fingerprint_survives_a_line_shift(tmp_path: Path) -> None:
    body = "import pickle\n\ndef f(b):\n    return pickle.loads(b)\n"

    def first_finding(name: str, text: str) -> Finding:
        repo = Repo(tmp_path / name)
        repo.commit()
        repo.write({"m.py": text})
        return scan(repo.diff(), MemorySource(repo.files())).findings[0]

    first = first_finding("a", body)
    shifted = first_finding("b", "# a new comment on top\n" + body)
    assert first.location.start_line + 1 == shifted.location.start_line
    assert first.fingerprint == shifted.fingerprint
