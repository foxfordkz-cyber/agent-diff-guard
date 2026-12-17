"""Core data model. Frozen, slotted dataclasses; no third-party dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

FileStatus = Literal["added", "modified", "deleted", "renamed"]


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


@dataclass(frozen=True, slots=True)
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    added: tuple[int, ...]
    """Post-image line numbers of the ``+`` lines in this hunk."""


@dataclass(frozen=True, slots=True)
class FileDiff:
    path: str
    """Post-image path (pre-image path for deleted files), POSIX, no ``a/``/``b/`` prefix."""
    old_path: str | None
    status: FileStatus
    hunks: tuple[Hunk, ...] = ()
    is_binary: bool = False

    @property
    def added_lines(self) -> frozenset[int]:
        return frozenset(line for hunk in self.hunks for line in hunk.added)


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    path: str
    line: int
    end_line: int
    col: int
    """1-based column of the anchor node."""
    message: str
    snippet: str
    confidence: float = 1.0
    verified: bool | None = None

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.rule_id, self.path, self.line)


@dataclass(frozen=True, slots=True)
class ParseIssue:
    path: str
    line: int | None
    message: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    findings: tuple[Finding, ...]
    parse_issues: tuple[ParseIssue, ...] = ()
    notes: tuple[str, ...] = ()
    files_scanned: int = 0
    duration_ms: float = 0.0
    cost_usd: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None, key=lambda s: s.rank)
