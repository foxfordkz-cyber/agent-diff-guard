"""The finding contract (Pydantic v2). The CLI's JSON output and the SARIF output are both
rendered from :class:`AuditReport`."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION: Final = "1.0"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """info=0 … critical=4, so severities compare with plain integers."""
        return list(Severity)[::-1].index(self)


class RuleId(StrEnum):
    """The twelve rules of ARCHITECTURE_SPEC.md."""

    SILENT_EXCEPTION = "ADG001"
    BLOCKING_IO_IN_ASYNC = "ADG002"
    UNRESOLVABLE_IMPORT = "ADG003"
    SQL_INJECTION = "ADG004"
    SSRF = "ADG005"
    HARDCODED_SECRET = "ADG006"  # noqa: S105 - a rule id, not a password
    ORM_QUERY_IN_LOOP = "ADG007"
    UNBOUNDED_EXTERNAL_CALL = "ADG008"
    MUTABLE_SHARED_STATE = "ADG009"
    UNSAFE_DESERIALIZATION = "ADG010"
    DEAD_OR_SHADOWED_CODE = "ADG011"
    PROMPT_INJECTION_SINK = "ADG012"


def _no_traversal(p: str) -> str:
    # pydantic-core regexes are Rust regexes (no look-around), so '..' is checked here.
    # Backslashes are rejected, not converted: diff_parser normalises paths before they get here.
    if ".." in p.split("/") or "\\" in p:
        raise ValueError("path must be repository-relative POSIX without '..' segments")
    return p


RelPath = Annotated[
    str,
    Field(min_length=1, max_length=4096, pattern=r"^[^/\x00][^\x00]*$"),
    AfterValidator(_no_traversal),
]
Line = Annotated[int, Field(ge=1, description="1-based line in the post-image")]
Column = Annotated[int, Field(ge=1, description="1-based column in Unicode code points")]


class SourceSpan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: RelPath
    start_line: Line
    end_line: Line
    start_column: Column | None = None
    end_column: Column | None = None
    snippet: Annotated[str, Field(max_length=2000)] | None = None

    @model_validator(mode="after")
    def _ordered(self) -> SourceSpan:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        if (
            self.end_line == self.start_line
            and self.start_column is not None
            and self.end_column is not None
            and self.end_column < self.start_column
        ):
            raise ValueError("end_column must be >= start_column on a single-line span")
        return self


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: RuleId
    rule_name: Annotated[str, Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")]
    severity: Severity
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]
    message: Annotated[str, Field(min_length=1, max_length=1000)]
    location: SourceSpan
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]

    @staticmethod
    def make_fingerprint(rule_id: str, path: str, line_text: str, occurrence: int) -> str:
        """Stable across line shifts: hashes the whitespace-normalised source line, not its number."""
        key = "\x1f".join((rule_id, path, " ".join(line_text.split()), str(occurrence)))
        return hashlib.sha256(key.encode()).hexdigest()[:32]


class Suppression(BaseModel):
    """A finding silenced by an `# adg: ignore[...]` comment. It does not count towards the gate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding: Finding
    reason: Annotated[str, Field(min_length=1, max_length=500)]


class ParseIssue(BaseModel):
    """A file that could not be analysed, or only in part (syntax error, missing post-image,
    unreadable manifest)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: RelPath
    line: Line | None = None
    message: Annotated[str, Field(min_length=1, max_length=1000)]


class ToolInfo(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: Literal["agent-diff-guard"] = "agent-diff-guard"
    version: str


Gate = Literal["pass", "warn", "fail"]


def not_analysed(parse_issues: list[ParseIssue], files_scanned: list[str]) -> list[str]:
    """Changed Python files the rules never saw. (An issue with a manifest does not name a .py file.)"""
    return sorted({p.path for p in parse_issues if p.path.endswith(".py")} - set(files_scanned))


def expected_gate(
    findings: list[Finding], parse_issues: list[ParseIssue], files_scanned: list[str], fail_on: Severity
) -> Gate:
    """``fail`` also for a file that was not analysed: otherwise a change could pass by being unreadable."""
    if any(f.severity.rank >= fail_on.rank for f in findings) or not_analysed(parse_issues, files_scanned):
        return "fail"
    return "warn" if findings or parse_issues else "pass"


Outcome = Literal["confirmed", "rejected", "uncertain", "unverified"]
StopReason = Literal["max_calls", "token_budget", "cost_budget", "overrun"]


class VerificationRecord(BaseModel):
    """What the LLM verifier did with one eligible finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    verdict: Outcome
    original_severity: Severity
    note: Annotated[str, Field(max_length=500)] = ""


class Verification(BaseModel):
    """Present only when `adg scan --llm` ran. Token counts are what the provider reported."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    model: str
    calls: Annotated[int, Field(ge=0)]
    input_tokens: Annotated[int, Field(ge=0)]
    output_tokens: Annotated[int, Field(ge=0)]
    cost_usd: Annotated[float, Field(ge=0)] | None = None
    max_tokens: Annotated[int, Field(ge=0)]
    max_calls: Annotated[int, Field(ge=0)]
    max_cost_usd: Annotated[float, Field(ge=0)] | None = None
    stopped: list[StopReason] = Field(default_factory=list)
    dropped_verdicts: Annotated[int, Field(ge=0)] = 0
    records: list[VerificationRecord] = Field(default_factory=list)


class AuditReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    tool: ToolInfo
    files_scanned: list[RelPath]
    findings: list[Finding]
    suppressed: list[Suppression] = Field(default_factory=list)
    parse_issues: list[ParseIssue] = Field(default_factory=list)
    fail_on: Severity = Severity.HIGH
    gate: Gate
    verification: Verification | None = None

    @model_validator(mode="after")
    def _gate_consistent(self) -> AuditReport:
        """A report cannot claim ``pass`` while it holds a blocking finding."""
        expected = expected_gate(self.findings, self.parse_issues, self.files_scanned, self.fail_on)
        if self.gate != expected:
            raise ValueError(f"gate={self.gate!r} inconsistent with findings (expected {expected!r})")
        return self
