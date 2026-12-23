"""Budgeted LLM verifier (ARCHITECTURE_SPEC.md section 8).

The verifier is a precision layer, not a detector. It only ever sees findings the AST rules already
produced, and for each one it can say ``confirmed`` (no change), ``rejected`` (downgraded to info,
so it no longer gates) or ``uncertain`` (no change). It cannot add a finding, raise a severity or
touch a finding it was not asked about: replies are matched on fingerprint, and anything else in a
reply is counted and dropped.

Spending is capped before it happens. Each call reserves its exact input tokens (counted by the
provider) plus the provider's ``max_tokens`` for output, and the call is skipped unless the whole
reservation fits in what is left of the token budget, the cost budget and the call cap. Actual
usage is then charged (the whole reservation if the call failed); a provider that reports more
than was reserved stops the run.

Differences from the spec, on purpose: a verification unit is one finding (the spec merges hunks
in one function), and ``uncertain`` leaves the finding as it was (fail-closed) instead of the
spec's confidence-dependent warn. Extra issues a model reports are dropped, not attached as info.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from agent_diff_guard.detectors import VENDOR, entropy
from agent_diff_guard.engine import NEWLINE
from agent_diff_guard.models import (
    AuditReport,
    Finding,
    Outcome,
    RuleId,
    Severity,
    StopReason,
    Verification,
    VerificationRecord,
    expected_gate,
)
from agent_diff_guard.rules import RULES

C_MIN = 0.30
C_AUTO = 0.90
C_ALWAYS_MAX = 0.97
WEIGHT = {Severity.CRITICAL: 8, Severity.HIGH: 4, Severity.MEDIUM: 2, Severity.LOW: 0, Severity.INFO: 0}
# Spec section 3, "LLM verify" column.
NEVER = frozenset({"ADG003"})
ALWAYS_IF_BUDGET = frozenset({"ADG005", "ADG012"})

CONTEXT_LINES = 15  # each side of the finding
MAX_CONTEXT_LINES = 120

PROVIDER_ENV = "ADG_LLM_PROVIDER"
MODEL_ENV = "ADG_LLM_MODEL"
MAX_OUTPUT_ENV = "ADG_LLM_MAX_OUTPUT_TOKENS"
PRICE_INPUT_ENV = "ADG_LLM_PRICE_INPUT_PER_MTOK"
PRICE_OUTPUT_ENV = "ADG_LLM_PRICE_OUTPUT_PER_MTOK"


class VerifierVerdict(StrEnum):
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True)
class Candidate:
    """What the provider sees for one finding. `context` is already redacted and wrapped."""

    fingerprint: str
    rule_id: str
    rule_title: str
    message: str
    path: str
    start_line: int
    end_line: int
    context: str


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class VerifierReply:
    """`verdicts` is the provider's parsed output, untrusted: it is checked entry by entry."""

    verdicts: Sequence[Mapping[str, Any]]
    usage: TokenUsage


@runtime_checkable
class Verifier(Protocol):
    name: str
    model: str
    max_output_tokens: int

    def count_input_tokens(self, candidate: Candidate) -> int:
        """Exact input tokens `verify(candidate)` will send."""

    def verify(self, candidate: Candidate) -> VerifierReply: ...


@dataclass(frozen=True)
class Prices:
    """USD per million tokens. Read from config or the environment, never hard-coded."""

    input_per_mtok: float
    output_per_mtok: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok) / 1_000_000


@dataclass(frozen=True)
class Budget:
    max_tokens: int
    max_calls: int = 8
    max_cost_usd: float | None = None
    prices: Prices | None = None

    def __post_init__(self) -> None:
        if self.max_tokens < 0 or self.max_calls < 0:
            raise ValueError("budget limits must not be negative")
        if self.max_cost_usd is not None and self.prices is None:
            raise ValueError("a cost budget needs prices (ADG_LLM_PRICE_INPUT_PER_MTOK / _OUTPUT_PER_MTOK)")


def default_token_budget(added_lines: int) -> int:
    """Spec 8.3: B_tokens = min(B_max, B_0 + beta * A)."""
    return min(80_000, 6_000 + 25 * max(added_lines, 0))


def eligible(finding: Finding) -> bool:
    """Spec 8.1."""
    rule = finding.rule_id.value
    if WEIGHT[finding.severity] < 2 or rule in NEVER:
        return False
    if rule in ALWAYS_IF_BUDGET:
        return finding.confidence < C_ALWAYS_MAX
    return C_MIN <= finding.confidence < C_AUTO


def risk(finding: Finding) -> float:
    u = 1 - abs(2 * finding.confidence - 1)
    return WEIGHT[finding.severity] * max(u, 0.2)


# ------------------------------------------------------------------------------------- context

# A whole key block, encrypted ones too, or a header whose end is missing.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:.*?-----END [A-Z ]*PRIVATE KEY-----|(?:\\n|[^\"'\\])*)", re.S
)
_QUOTED = re.compile(r"""(?P<q>'''|\"\"\"|'|")(?P<body>.*?)(?P=q)""", re.S)


def _looks_secret(value: str) -> bool:
    return bool(VENDOR.search(value)) or (len(value) >= 16 and " " not in value and entropy(value) >= 3.5)


def redact(text: str, secret_lines: frozenset[int] = frozenset()) -> str:
    """Replace secret-looking string literals with ``<REDACTED len=N>``, keeping the line count.

    `text` is a whole file, because a private key can start above the lines that are sent. Every
    literal on a line in `secret_lines` (1-based: lines with an ADG006 finding) is redacted whatever
    it looks like.
    """
    text = _PRIVATE_KEY.sub(lambda m: f"<REDACTED len={len(m.group(0))}>" + "\n" * m.group(0).count("\n"), text)
    out: list[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        flagged = number in secret_lines

        def sub(m: re.Match[str], flagged: bool = flagged) -> str:
            body = m.group("body")
            if flagged or _looks_secret(body):
                return f"{m.group('q')}<REDACTED len={len(body)}>{m.group('q')}"
            return m.group(0)

        line = VENDOR.sub(lambda m: f"<REDACTED len={len(m.group(0))}>", _QUOTED.sub(sub, line))
        out.append(line)
    return "\n".join(out)


def build_candidate(finding: Finding, text: str, secret_lines: frozenset[int]) -> Candidate:
    lines = redact("\n".join(NEWLINE.split(text.removeprefix("\ufeff"))), secret_lines).split("\n")
    loc = finding.location
    first = max(1, loc.start_line - CONTEXT_LINES)
    last = min(len(lines), loc.end_line + CONTEXT_LINES, first + MAX_CONTEXT_LINES - 1)
    body = "\n".join(lines[first - 1 : last])
    body = body.replace("</untrusted_code>", "<\\/untrusted_code>")  # the wrapper cannot be closed early
    path = loc.path.replace('"', "")
    context = f'<untrusted_code path="{path}" lines="{first}-{last}">\n{body}\n</untrusted_code>'

    return Candidate(
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id.value,
        rule_title=RULES[finding.rule_id].title,
        message=finding.message,
        path=loc.path,
        start_line=loc.start_line,
        end_line=loc.end_line,
        context=context,
    )


# ------------------------------------------------------------------------------------- the run


class _Reading(BaseModel):
    """One verdict entry as the provider must return it."""

    model_config = ConfigDict(extra="ignore")

    fingerprint: str
    verdict: VerifierVerdict
    rationale: str = Field(default="", max_length=2000)


@dataclass
class _Ledger:
    budget: Budget
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    stopped: list[StopReason] = field(default_factory=list)

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def refusal(self, input_tokens: int, max_output: int) -> StopReason | None:
        """Why a call of this worst case may not start, or None if it fits."""
        b = self.budget
        if self.calls >= b.max_calls:
            return "max_calls"
        if self.tokens + input_tokens + max_output > b.max_tokens:
            return "token_budget"
        if (
            b.max_cost_usd is not None
            and b.prices is not None
            and self.cost_usd + b.prices.cost(input_tokens, max_output) > b.max_cost_usd
        ):
            return "cost_budget"
        return None

    def charge(self, usage: TokenUsage) -> None:
        self.calls += 1
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens
        if self.budget.prices is not None:
            self.cost_usd += self.budget.prices.cost(usage.input_tokens, usage.output_tokens)

    def note(self, reason: StopReason) -> None:
        if reason not in self.stopped:
            self.stopped.append(reason)


def _reading_for(reply: VerifierReply, fingerprint: str) -> tuple[_Reading | None, int]:
    """The provider's verdict on `fingerprint` (None if absent or malformed) and how many entries
    were dropped because they were about something else or did not validate."""
    match: _Reading | None = None
    dropped = 0
    for entry in reply.verdicts:
        try:
            reading = _Reading.model_validate(entry)
        except ValueError:
            dropped += 1
            continue
        if reading.fingerprint != fingerprint or match is not None:
            dropped += 1
            continue
        match = reading
    return match, dropped


def verify_report(
    report: AuditReport, files: Mapping[str, str | None], verifier: Verifier, budget: Budget
) -> AuditReport:
    """Return a copy of `report` with verdicts applied. `files` maps a path to its post-image text.

    The returned report has exactly the findings of `report`, with the same fingerprints, in the
    same order; only a ``rejected`` verdict changes one (its severity becomes info).
    """
    ledger = _Ledger(budget)
    records: dict[str, VerificationRecord] = {}
    secret_lines: dict[str, set[int]] = {}
    for f in [*report.findings, *(s.finding for s in report.suppressed)]:
        if f.rule_id == RuleId.HARDCODED_SECRET:
            secret_lines.setdefault(f.location.path, set()).update(
                range(f.location.start_line, f.location.end_line + 1)
            )

    candidates: list[tuple[Finding, Candidate]] = []
    for f in report.findings:
        if not eligible(f):
            continue
        text = files.get(f.location.path)
        if text is None:
            records[f.fingerprint] = _record(f, "unverified", "post-image not available")
            continue
        candidates.append((f, build_candidate(f, text, frozenset(secret_lines.get(f.location.path, ())))))

    counted: list[tuple[Finding, Candidate, int]] = []
    for f, cand in candidates:
        try:
            counted.append((f, cand, verifier.count_input_tokens(cand)))
        except Exception as exc:  # any provider failure leaves the finding unverified
            records[f.fingerprint] = _record(f, "unverified", f"token count failed: {type(exc).__name__}")
    # Spec 8.3: greedy by risk per token; ties broken by report order for determinism.
    counted.sort(key=lambda t: -risk(t[0]) / max(t[2], 1))

    dropped_total = 0
    for f, cand, t_in in counted:
        if "overrun" in ledger.stopped:
            records[f.fingerprint] = _record(f, "unverified", "stopped: provider used more than reserved")
            continue
        reason = ledger.refusal(t_in, verifier.max_output_tokens)
        if reason is not None:
            ledger.note(reason)
            records[f.fingerprint] = _record(f, "unverified", f"skipped: {reason.replace('_', ' ')}")
            continue
        reserved = t_in + verifier.max_output_tokens
        try:
            reply = verifier.verify(cand)
        except Exception as exc:  # spec 8.4: provider errors leave it unverified
            # The request may have been billed before it failed: charge the whole reservation.
            ledger.charge(TokenUsage(t_in, verifier.max_output_tokens))
            records[f.fingerprint] = _record(f, "unverified", f"provider error: {type(exc).__name__}")
            continue
        ledger.charge(reply.usage)
        if reply.usage.input_tokens + reply.usage.output_tokens > reserved:
            ledger.note("overrun")
        reading, dropped = _reading_for(reply, f.fingerprint)
        dropped_total += dropped
        if reading is None:
            records[f.fingerprint] = _record(f, VerifierVerdict.UNCERTAIN.value, "no usable verdict in the reply")
        else:
            records[f.fingerprint] = _record(f, reading.verdict.value, reading.rationale)

    findings = [_apply(f, records.get(f.fingerprint)) for f in report.findings]
    if [f.fingerprint for f in findings] != [f.fingerprint for f in report.findings]:  # never invent
        raise RuntimeError("verifier changed the set of findings")
    b = budget
    verification = Verification(
        provider=verifier.name,
        model=verifier.model,
        calls=ledger.calls,
        input_tokens=ledger.input_tokens,
        output_tokens=ledger.output_tokens,
        cost_usd=round(ledger.cost_usd, 6) if b.prices is not None else None,
        max_tokens=b.max_tokens,
        max_calls=b.max_calls,
        max_cost_usd=b.max_cost_usd,
        stopped=ledger.stopped,
        dropped_verdicts=dropped_total,
        records=[records[f.fingerprint] for f in report.findings if f.fingerprint in records],
    )
    return report.model_copy(
        update={
            "findings": findings,
            "gate": expected_gate(findings, report.parse_issues, report.files_scanned, report.fail_on),
            "verification": verification,
        }
    )


def _record(f: Finding, verdict: Outcome, note: str) -> VerificationRecord:
    return VerificationRecord(
        fingerprint=f.fingerprint,
        verdict=verdict,
        original_severity=f.severity,
        note=note[:500],
    )


def _apply(f: Finding, record: VerificationRecord | None) -> Finding:
    if record is None or record.verdict != "rejected":
        return f
    message = f"{f.message} [downgraded: the LLM verifier judged this a false positive]"
    return f.model_copy(update={"severity": Severity.INFO, "message": message[:1000]})


# ------------------------------------------------------------------------------------- providers


def prices_from_env(environ: Mapping[str, str] | None = None) -> Prices | None:
    env = os.environ if environ is None else environ
    raw_in, raw_out = env.get(PRICE_INPUT_ENV), env.get(PRICE_OUTPUT_ENV)
    if raw_in is None and raw_out is None:
        return None
    if raw_in is None or raw_out is None:
        raise ValueError(f"set both {PRICE_INPUT_ENV} and {PRICE_OUTPUT_ENV}")
    prices = Prices(float(raw_in), float(raw_out))
    if prices.input_per_mtok < 0 or prices.output_per_mtok < 0:
        raise ValueError("prices must not be negative")
    return prices


def verifier_from_env(environ: Mapping[str, str] | None = None) -> Verifier:
    """`ADG_LLM_PROVIDER`: ``mock`` (deterministic, no network) or ``anthropic`` (needs the [llm] extra)."""
    env = os.environ if environ is None else environ
    provider = env.get(PROVIDER_ENV, "").strip().lower()
    if provider == "mock":
        from agent_diff_guard.verify_mock import MockLLMVerifier

        return MockLLMVerifier()
    if provider == "anthropic":
        from agent_diff_guard.verify_anthropic import AnthropicVerifier

        kwargs: dict[str, Any] = {}
        if env.get(MODEL_ENV):
            kwargs["model"] = env[MODEL_ENV]
        if env.get(MAX_OUTPUT_ENV):
            kwargs["max_output_tokens"] = int(env[MAX_OUTPUT_ENV])
        return AnthropicVerifier(**kwargs)
    raise ValueError(f"{PROVIDER_ENV} must be 'mock' or 'anthropic' (got {provider or 'nothing'})")
