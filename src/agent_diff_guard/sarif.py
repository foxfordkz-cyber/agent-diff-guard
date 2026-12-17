"""AuditReport -> SARIF 2.1.0, shaped for GitHub code scanning (`upload-sarif`)."""

from __future__ import annotations

from typing import Any

from agent_diff_guard.models import AuditReport, Finding, Severity, SourceSpan
from agent_diff_guard.rules import REPO_URL, RULES

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

# SARIF has no "critical" level; GitHub buckets security alerts by the rule's security-severity.
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _location(span: SourceSpan) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": span.start_line, "endLine": span.end_line}
    if span.start_column is not None:
        region["startColumn"] = span.start_column
    if span.end_column is not None:
        region["endColumn"] = span.end_column
    if span.snippet:
        region["snippet"] = {"text": span.snippet}
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": span.path, "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }


def _result(f: Finding, rule_index: dict[str, int]) -> dict[str, Any]:
    return {
        "ruleId": f.rule_id.value,
        "ruleIndex": rule_index[f.rule_id.value],
        "level": LEVEL[f.severity],
        "message": {"text": f.message},
        "locations": [_location(f.location)],
        # GitHub computes primaryLocationLineHash itself; this key is ours, for baselines.
        "partialFingerprints": {"agentDiffGuard/v1": f.fingerprint},
        "properties": {"severity": f.severity.value, "confidence": f.confidence},
    }


def to_sarif(report: AuditReport, *, category: str = "agent-diff-guard") -> dict[str, Any]:
    descriptors: list[dict[str, Any]] = []
    for rid in sorted({f.rule_id for f in report.findings}):
        meta = RULES[rid]
        props: dict[str, Any] = {
            "tags": (["security"] if meta.security else ["correctness"])
            + [f"external/cwe/{c.lower()}" for c in meta.cwe],
            "precision": meta.precision,
        }
        if meta.security_severity:
            props["security-severity"] = meta.security_severity
        else:
            props["problem.severity"] = "error" if meta.default_severity.rank >= Severity.HIGH.rank else "warning"
        descriptors.append(
            {
                "id": rid.value,
                "name": meta.name,
                "shortDescription": {"text": meta.title},
                "helpUri": meta.help_uri,
                "help": {"text": f"{meta.title}. See {meta.help_uri}"},
                "defaultConfiguration": {"level": LEVEL[meta.default_severity]},
                "properties": props,
            }
        )
    rule_index = {d["id"]: i for i, d in enumerate(descriptors)}
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool.name,
                        "semanticVersion": report.tool.version,
                        "informationUri": REPO_URL,
                        "rules": descriptors,
                    }
                },
                "automationDetails": {"id": f"{category}/"},
                "columnKind": "unicodeCodePoints",
                "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "Repository root"}}},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": f"{p.path}: {p.message}"}}
                            for p in report.parse_issues
                        ],
                    }
                ],
                "results": [_result(f, rule_index) for f in report.findings],
                "properties": {"gate": report.gate},
            }
        ],
    }
