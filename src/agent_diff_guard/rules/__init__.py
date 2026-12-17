"""The deterministic rule set, ADG001-ADG012."""

from __future__ import annotations

from agent_diff_guard.rules.adg001_silent_except import SilentExcept
from agent_diff_guard.rules.adg002_blocking_io_in_async import BlockingIoInAsync
from agent_diff_guard.rules.adg003_hallucinated_import import HallucinatedImport
from agent_diff_guard.rules.adg004_sql_injection import SqlInjection
from agent_diff_guard.rules.adg005_ssrf import Ssrf
from agent_diff_guard.rules.adg006_hardcoded_secret import HardcodedSecret
from agent_diff_guard.rules.adg007_orm_n_plus_one import OrmNPlusOne
from agent_diff_guard.rules.adg008_missing_http_timeout import MissingHttpTimeout
from agent_diff_guard.rules.adg009_mutable_default import MutableDefault
from agent_diff_guard.rules.adg010_unsafe_deserialization import UnsafeDeserialization
from agent_diff_guard.rules.adg011_dead_stub import DeadStub
from agent_diff_guard.rules.adg012_prompt_injection_sink import PromptInjectionSink
from agent_diff_guard.rules.base import Rule, RuleContext, RuleHit

__all__ = ["ALL_RULES", "Rule", "RuleContext", "RuleHit", "get_rule", "select_rules"]

ALL_RULES: tuple[Rule, ...] = (
    SilentExcept(),
    BlockingIoInAsync(),
    HallucinatedImport(),
    SqlInjection(),
    Ssrf(),
    HardcodedSecret(),
    OrmNPlusOne(),
    MissingHttpTimeout(),
    MutableDefault(),
    UnsafeDeserialization(),
    DeadStub(),
    PromptInjectionSink(),
)
_BY_KEY: dict[str, Rule] = {key: r for r in ALL_RULES for key in (r.id, r.name)}


def get_rule(key: str) -> Rule:
    """Look a rule up by id (``ADG004``) or name (``sql-injection``)."""
    try:
        return _BY_KEY[key.upper() if key.upper().startswith("ADG") else key]
    except KeyError:
        raise KeyError(f"unknown rule: {key}") from None


def select_rules(
    select: list[str] | None = None, ignore: list[str] | None = None
) -> tuple[Rule, ...]:
    """Rules filtered by ``select`` (default: all) minus ``ignore``; unknown keys raise KeyError."""
    chosen = [get_rule(k) for k in select] if select else list(ALL_RULES)
    dropped = {get_rule(k).id for k in ignore or []}
    return tuple(r for r in chosen if r.id not in dropped)
