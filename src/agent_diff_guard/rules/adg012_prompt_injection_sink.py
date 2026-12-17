"""ADG012: request input flowing into the system instruction of an LLM call."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import ClassVar

from agent_diff_guard.models import Severity
from agent_diff_guard.rules.base import RuleContext, RuleHit, TaintTracker, dotted_name

_PRIVILEGED_ROLES = frozenset({"system", "developer"})


class PromptInjectionSink:
    id: ClassVar[str] = "ADG012"
    name: ClassVar[str] = "prompt-injection-sink"
    severity: ClassVar[Severity] = Severity.HIGH
    description: ClassVar[str] = "Request input reaches the system instruction of an LLM call."

    def check(self, ctx: RuleContext) -> Iterator[RuleHit]:
        for call in ctx.calls:
            func = ctx.enclosing_function(call)
            name = dotted_name(call.func) or ""
            if func is None or not name:
                continue
            channel = _tainted_channel(ctx, call, name, ctx.taint(func))
            if channel:
                yield RuleHit(
                    call,
                    f"request input reaches the LLM {channel}; pass untrusted text "
                    "only in user messages",
                )


def _tainted_channel(
    ctx: RuleContext, call: ast.Call, name: str, taint: TaintTracker
) -> str | None:
    keywords = {k.arg: k.value for k in call.keywords if k.arg}
    if name.endswith((".chat.completions.create", ".responses.create")):
        if name.endswith(".responses.create") and taint.is_tainted(keywords.get("instructions")):
            return "instructions"
        messages = keywords.get("messages", keywords.get("input"))
        if isinstance(messages, ast.Name):
            messages = ctx.last_assignment(messages.id, call) or messages
        if messages is not None and _system_message_tainted(messages, taint):
            return "system message"
    elif name.endswith(".messages.create"):
        if taint.is_tainted(keywords.get("system")):
            return "system prompt"
    elif name.endswith(("GenerativeModel", ".generate_content")) and taint.is_tainted(
        keywords.get("system_instruction")
    ):
        return "system instruction"
    return None


def _system_message_tainted(messages: ast.expr, taint: TaintTracker) -> bool:
    if not isinstance(messages, ast.List | ast.Tuple):
        return False
    for element in messages.elts:
        if not isinstance(element, ast.Dict):
            continue
        fields = {
            k.value: v
            for k, v in zip(element.keys, element.values, strict=True)
            if isinstance(k, ast.Constant) and isinstance(k.value, str)
        }
        role = fields.get("role")
        if (
            isinstance(role, ast.Constant)
            and role.value in _PRIVILEGED_ROLES
            and taint.is_tainted(fields.get("content"))
        ):
            return True
    return False
