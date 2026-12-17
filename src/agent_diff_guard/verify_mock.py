"""Deterministic verifier for tests and CI: no network, no cost, fixed answers."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agent_diff_guard.verify import Candidate, TokenUsage, VerifierReply


class MockLLMVerifier:
    """Answers from `answers` (fingerprint -> entries to return), else confirms.

    `input_tokens` sets what `count_input_tokens` reports (default: one token per four bytes of
    the context, at least 1). `used_output_tokens` is the output usage each call reports.
    `extra` adds entries to every reply, to test that unrequested verdicts are dropped.
    """

    name = "mock"

    def __init__(
        self,
        answers: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
        *,
        model: str = "mock-1",
        max_output_tokens: int = 400,
        input_tokens: Callable[[Candidate], int] | None = None,
        used_output_tokens: int = 50,
        extra: Sequence[Mapping[str, Any]] = (),
        fail_on: frozenset[str] = frozenset(),
    ) -> None:
        self.model = model
        self.max_output_tokens = max_output_tokens
        self._answers = dict(answers or {})
        self._input_tokens = input_tokens or (lambda c: max(1, len(c.context.encode()) // 4))
        self._used_output = used_output_tokens
        self._extra = list(extra)
        self._fail_on = fail_on
        self.seen: list[Candidate] = []

    def count_input_tokens(self, candidate: Candidate) -> int:
        return self._input_tokens(candidate)

    def verify(self, candidate: Candidate) -> VerifierReply:
        self.seen.append(candidate)
        if candidate.fingerprint in self._fail_on:
            raise ConnectionError("mock provider failure")
        default = [{"fingerprint": candidate.fingerprint, "verdict": "confirmed", "rationale": "mock"}]
        verdicts = [*self._answers.get(candidate.fingerprint, default), *self._extra]
        return VerifierReply(
            verdicts=verdicts,
            usage=TokenUsage(input_tokens=self.count_input_tokens(candidate), output_tokens=self._used_output),
        )
