"""Rule catalog: metadata only. The detection logic lives in ``detectors.py``."""

from __future__ import annotations

from dataclasses import dataclass

from agent_diff_guard.models import RuleId, Severity

REPO_URL = "https://github.com/foxfordkz-cyber/agent-diff-guard"
# One page per rule in docs/rules/; tests/test_rule_docs.py checks that every helpUri has a file.
DOCS_URL = f"{REPO_URL}/blob/main/docs/rules"


@dataclass(frozen=True)
class RuleMeta:
    id: RuleId
    name: str
    title: str
    default_severity: Severity
    security: bool
    cwe: tuple[str, ...]
    precision: str  # SARIF/GitHub: very-high | high | medium | low
    security_severity: str | None  # GitHub code scanning reads this from the rule only, "0.1".."10.0"
    # Shown by `adg scan --explain`. The code-quality rules have them; the others link to their page.
    why: str | None = None
    fix: str | None = None

    @property
    def help_uri(self) -> str:
        return f"{DOCS_URL}/{self.id.value}.md"


RULES: dict[RuleId, RuleMeta] = {
    m.id: m
    for m in [
        RuleMeta(
            id=RuleId.SILENT_EXCEPTION,
            name="silent-exception-swallow",
            title="Broad exception swallowed without logging or re-raise",
            default_severity=Severity.MEDIUM,
            security=False,
            cwe=("CWE-390", "CWE-396"),
            precision="high",
            security_severity=None,
            why=(
                "The failure leaves no trace: the caller carries on as if the step had worked, and nobody can tell "
                "later what broke."
            ),
            fix=(
                "Catch the exception you expect (`except KeyError:`) and let the rest propagate. If any failure "
                "really is acceptable here, record it first with `logging.exception(...)`."
            ),
        ),
        RuleMeta(
            id=RuleId.BLOCKING_IO_IN_ASYNC,
            name="blocking-io-in-async",
            title="Blocking call inside async def runs on the event loop",
            default_severity=Severity.HIGH,
            security=False,
            cwe=("CWE-400",),
            precision="high",
            security_severity=None,
            why=(
                "An event loop runs one thing at a time: until this call returns, every other task in the process "
                "waits."
            ),
            fix=(
                "Await an async equivalent (`asyncio.sleep`, `httpx.AsyncClient`, "
                "`asyncio.create_subprocess_exec`), or run the call in a thread with `await "
                "asyncio.to_thread(func, ...)`."
            ),
        ),
        RuleMeta(
            id=RuleId.UNRESOLVABLE_IMPORT,
            name="unresolvable-import",
            title="Import not resolvable to stdlib, first-party or a declared dependency",
            default_severity=Severity.HIGH,
            security=True,
            cwe=("CWE-829", "CWE-1357"),
            precision="very-high",
            security_severity="8.1",
            why=(
                "The import works only where the package happens to be installed: a clean install of this project "
                "stops with ModuleNotFoundError."
            ),
            fix=(
                "Check that the package exists and is the one you mean, then declare it in `pyproject.toml` or "
                "`requirements*.txt`. Put an optional import in `try: ... except ImportError:`."
            ),
        ),
        RuleMeta(
            id=RuleId.SQL_INJECTION,
            name="sql-injection-string-built-query",
            title="Non-constant data interpolated into raw SQL",
            default_severity=Severity.HIGH,  # does not use the taint pass yet, so origin is unknown
            security=True,
            cwe=("CWE-89",),
            precision="high",
            security_severity="9.1",
        ),
        RuleMeta(
            id=RuleId.SSRF,
            name="ssrf-unvalidated-url",
            title="Untrusted URL reaches an HTTP client without destination validation",
            default_severity=Severity.HIGH,
            security=True,
            cwe=("CWE-918",),
            precision="medium",
            security_severity="8.6",
        ),
        RuleMeta(
            id=RuleId.HARDCODED_SECRET,
            name="hardcoded-secret",
            title="Credential committed in source",
            default_severity=Severity.CRITICAL,
            security=True,
            cwe=("CWE-798", "CWE-312"),
            precision="high",
            security_severity="9.0",
        ),
        RuleMeta(
            id=RuleId.ORM_QUERY_IN_LOOP,
            name="orm-query-in-loop",
            title="ORM query executed once per loop iteration (N+1)",
            default_severity=Severity.MEDIUM,
            security=False,
            cwe=("CWE-1073",),
            precision="medium",
            security_severity=None,
            why=(
                "The loop sends one query per item: 1,000 items cost 1,000 round trips, which a small test "
                "database does not show."
            ),
            fix=(
                "Fetch everything with one query before the loop (`filter(id__in=ids)` in Django, "
                "`where(Model.id.in_(ids))` in SQLAlchemy) and look the items up in a dict."
            ),
        ),
        RuleMeta(
            id=RuleId.UNBOUNDED_EXTERNAL_CALL,
            name="unbounded-external-call",
            title="Network/LLM call or retry policy without a timeout or stop condition",
            default_severity=Severity.HIGH,
            security=False,
            cwe=("CWE-400", "CWE-835"),
            precision="high",
            security_severity=None,
            why=(
                "If the other side stops answering, the call or the retry loop never ends and holds its thread, "
                "worker or connection."
            ),
            fix=(
                "Pass an explicit `timeout=`, and give every retry a limit: `stop=stop_after_attempt(5)`, "
                "`max_tries=5`, or an attempt counter or deadline checked in the loop."
            ),
        ),
        RuleMeta(
            id=RuleId.MUTABLE_SHARED_STATE,
            name="mutable-default-or-shared-state",
            title="Mutable default argument or request data stored in module-level state",
            default_severity=Severity.MEDIUM,
            security=True,
            cwe=("CWE-1188", "CWE-362"),
            precision="high",
            security_severity="6.5",
            why="The object is created once and then shared, so data from one call or request shows up in the next.",
            fix=(
                "Default to `None` and build the value inside the function. Keep per-request data out of "
                "module-level variables."
            ),
        ),
        RuleMeta(
            id=RuleId.UNSAFE_DESERIALIZATION,
            name="unsafe-deserialization-or-eval",
            title="eval/exec/pickle/unsafe YAML can execute attacker-controlled code",
            default_severity=Severity.HIGH,  # does not use the taint pass yet, so origin is unknown
            security=True,
            cwe=("CWE-502", "CWE-95"),
            precision="high",
            security_severity="9.3",
        ),
        RuleMeta(
            id=RuleId.DEAD_OR_SHADOWED_CODE,
            name="dead-or-shadowed-code",
            title="Unreachable code or a later stub definition shadowing a real one",
            default_severity=Severity.MEDIUM,
            security=False,
            cwe=("CWE-561",),
            precision="high",
            security_severity=None,
            why=(
                "The code never runs, or a later definition silently replaces it, so the program does not do what "
                "the source seems to say."
            ),
            fix="Delete the unreachable or duplicate code, or write the missing body.",
        ),
        RuleMeta(
            id=RuleId.PROMPT_INJECTION_SINK,
            name="prompt-injection-sink",
            title="Untrusted text concatenated into a system prompt or tool instruction",
            default_severity=Severity.HIGH,
            security=True,
            cwe=("CWE-1427",),
            precision="medium",
            security_severity="7.8",
        ),
    ]
}
