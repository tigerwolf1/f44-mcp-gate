"""
Deterministic Policy Engine & Runaway Loop Guard for Transparent MCP Proxying.

Evaluates every incoming MCP `tools/call` against ordered tenant/server rules:
- Tool name glob / regex matching (e.g., `delete_*`, `sql_*`, `*`)
- Argument path conditions (`regex`, `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `contains`, `not_ends_with`, `exists`)
- Three deterministic outcomes: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`
- Automatic `tools/list` filtering to hide unconditionally denied tools from agents
- Sliding-window runaway loop & identical-call burst detector (aborts stuck agents)
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import fnmatch
import threading
import time
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

import regex

from .safe_regex import RegexTimeout, compile_or_raise, search as regex_search


@dataclass(frozen=True)
class PolicyDecision:
    action: str  # "ALLOW" | "DENY" | "REQUIRE_APPROVAL"
    rule_id: Optional[str]
    rule_name: str
    reason: str
    timeout_seconds: int = 120


def _resolve_arg_path(arguments: Dict[str, Any], path: str) -> Tuple[bool, Any]:
    """Resolves dot-separated paths like `recipient.email` or `amount_usd` inside tool arguments."""
    if not path or path == "*":
        return True, arguments
    cur: Any = arguments
    for segment in path.split("."):
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        else:
            return False, None
    return True, cur


_OPS = frozenset(
    {"regex", "eq", "neq", "gt", "gte", "lt", "lte", "contains", "not_ends_with", "exists"}
)
_SQL_COMMENT_RE = regex.compile(r"/\*.*?\*/|--[^\n]*", regex.DOTALL)


def validate_tool_pattern(pattern: str) -> None:
    """Raises ValueError if a `re:` pattern does not compile (it would otherwise never match)."""
    pat = str(pattern or "").strip()
    if pat.startswith("re:"):
        compile_or_raise(pat[3:])


def validate_arg_conditions(conditions: Any) -> None:
    """Raises ValueError for a condition that could never match, instead of saving a rule that does nothing."""
    if not isinstance(conditions, list):
        raise ValueError("arg_conditions must be a list.")
    for cond in conditions:
        if not isinstance(cond, dict):
            raise ValueError("each arg_condition must be an object.")
        op = str(cond.get("op") or "exists").strip().lower()
        if op not in _OPS:
            raise ValueError(f"unknown operator '{op}' (use one of {', '.join(sorted(_OPS))}).")
        if not str(cond.get("path") or "").strip():
            raise ValueError("arg_condition needs a 'path' (use * for all arguments).")
        if op == "regex":
            compile_or_raise(str(cond.get("value") or ""))
        if op in ("gt", "gte", "lt", "lte"):
            try:
                float(cond.get("value"))  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise ValueError(f"operator '{op}' needs a numeric value.") from exc


def _leaf_strings(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        for v in node.values():
            yield from _leaf_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _leaf_strings(v)
    elif node is not None:
        yield str(node)


def _text_variants(raw: Any) -> List[str]:
    """
    The texts a `regex`/`contains` condition is tried against for DENY and REQUIRE_APPROVAL rules.

    `str(dict)` writes a newline as the two characters backslash-n, so `DROP\\s+TABLE` did not match
    SQL with a line break in it. The argument values themselves are therefore tried too, along with
    a copy that has SQL comments replaced by a space.
    """
    values = "\n".join(_leaf_strings(raw))
    return list(dict.fromkeys([str(raw), values, _SQL_COMMENT_RE.sub(" ", values)]))


def _matches_condition(arguments: Dict[str, Any], cond: Dict[str, Any], widen: bool = True) -> bool:
    """
    Evaluates one structured argument condition:
    {
      "path": "query",       # dot path into tool arguments (or "*" for full JSON string)
      "op": "regex",         # regex | eq | neq | gt | gte | lt | lte | contains | not_ends_with | exists
      "value": "(?i)\\b(DROP|DELETE|TRUNCATE)\\b"
    }
    """
    path = str(cond.get("path") or "").strip()
    op = str(cond.get("op") or "exists").strip().lower()
    expected = cond.get("value")

    if path == "*":
        found, actual = True, str(arguments)
        source: Any = arguments
    else:
        found, actual = _resolve_arg_path(arguments, path)
        source = actual

    if op == "exists":
        return found if expected is not False else (not found)
    if not found:
        return False

    if op == "regex":
        texts = _text_variants(source) if widen else [str(actual)]
        try:
            return any(regex_search(str(expected or ""), t) for t in texts)
        except regex.error:
            return False
    if op == "contains":
        texts = _text_variants(source) if widen else [str(actual)]
        return any(str(expected or "").lower() in t.lower() for t in texts)
    if op == "not_ends_with":
        return not str(actual).lower().endswith(str(expected or "").lower())
    if op == "eq":
        return actual == expected or str(actual) == str(expected)
    if op == "neq":
        return actual != expected and str(actual) != str(expected)

    try:
        num_actual = float(actual)
        num_expected = float(expected)
    except (TypeError, ValueError):
        return False

    if op == "gt":
        return num_actual > num_expected
    if op == "gte":
        return num_actual >= num_expected
    if op == "lt":
        return num_actual < num_expected
    if op == "lte":
        return num_actual <= num_expected
    return False


def matches_tool_pattern(tool_name: str, pattern: str) -> bool:
    pat = str(pattern or "*").strip()
    if pat.startswith("re:"):
        try:
            return regex_search(pat[3:], tool_name)
        except regex.error:
            return False
    return fnmatch.fnmatchcase(tool_name, pat)


def evaluate_policy(
    *,
    tool_name: str,
    arguments: Dict[str, Any],
    rules: List[Dict[str, Any]],
    allowed_tools: Optional[List[str]] = None,
    default_action: str = "ALLOW",
    default_timeout_seconds: int = 120,
) -> PolicyDecision:
    """
    Evaluates token tool allowlist first, then enabled policy rules sorted by ascending `priority`
    (lower number = higher precedence). First matching rule wins.
    """
    if allowed_tools:
        if not any(matches_tool_pattern(tool_name, pat) for pat in allowed_tools):
            return PolicyDecision(
                action="DENY",
                rule_id=None,
                rule_name="token_scope_allowlist",
                reason=f"Tool '{tool_name}' is outside this proxy token's allowed_tools scope.",
                timeout_seconds=0,
            )

    enabled_rules = [r for r in rules if r.get("enabled", True)]
    enabled_rules.sort(key=lambda r: (int(r.get("priority", 100)), str(r.get("id", ""))))

    for rule in enabled_rules:
        # ALLOW rules match only the literal text, so the extra text variants can never loosen a policy.
        widen = str(rule.get("action", "DENY")).upper() != "ALLOW"
        try:
            if not matches_tool_pattern(tool_name, str(rule.get("tool_pattern", "*"))):
                continue
            conditions = rule.get("arg_conditions") or []
            if conditions and not all(_matches_condition(arguments, c, widen) for c in conditions):
                continue
        except RegexTimeout:
            return PolicyDecision(
                action="DENY",
                rule_id=str(rule.get("id") or ""),
                rule_name=str(rule.get("name") or "unnamed_rule"),
                reason=f"Rule '{rule.get('name', 'unnamed_rule')}' took too long to evaluate; blocked rather than skipped.",
                timeout_seconds=0,
            )
        action = str(rule.get("action", "DENY")).upper()
        if action not in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            action = "DENY"
        return PolicyDecision(
            action=action,
            rule_id=str(rule.get("id") or ""),
            rule_name=str(rule.get("name") or "unnamed_rule"),
            reason=f"Matched policy rule '{rule.get('name', 'unnamed_rule')}' ({action}).",
            timeout_seconds=int(rule.get("timeout_seconds") or default_timeout_seconds),
        )

    return PolicyDecision(
        action=default_action,
        rule_id=None,
        rule_name="default_policy",
        reason=f"No explicit rule matched; applied default policy ({default_action}).",
        timeout_seconds=default_timeout_seconds,
    )


def filter_tools_list(
    tools: List[Dict[str, Any]],
    *,
    rules: List[Dict[str, Any]],
    allowed_tools: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Hides tools from `tools/list` that are unconditionally blocked by either the token's
    `allowed_tools` allowlist or an unconditional (no `arg_conditions`) `DENY` rule.
    """
    enabled_rules = sorted(
        [r for r in rules if r.get("enabled", True)],
        key=lambda r: (int(r.get("priority", 100)), str(r.get("id", ""))),
    )

    visible: List[Dict[str, Any]] = []
    for tool in tools:
        name = str(tool.get("name") or "")
        if allowed_tools and not any(matches_tool_pattern(name, p) for p in allowed_tools):
            continue
        blocked_unconditionally = False
        for rule in enabled_rules:
            if not matches_tool_pattern(name, str(rule.get("tool_pattern", "*"))):
                continue
            if rule.get("arg_conditions"):
                break
            if str(rule.get("action", "")).upper() == "DENY":
                blocked_unconditionally = True
            break
        if not blocked_unconditionally:
            visible.append(tool)
    return visible


class RunawayLoopGuard:
    """
    Detects stuck/looping agents calling the exact same `(tool_name, args_sha256)`
    repeatedly inside a short sliding window, and aborts the loop before damage or
    runaway spend occurs.
    """

    def __init__(self, max_identical_calls: int = 5, window_seconds: float = 30.0):
        self.max_identical_calls = max(2, int(max_identical_calls))
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._calls: Dict[Tuple[str, str, str, str], Deque[float]] = {}

    def check_and_record(
        self,
        *,
        tenant_id: str,
        session_key: str,
        tool_name: str,
        args_sha256: str,
    ) -> Tuple[bool, int]:
        """Returns `(allowed, count_in_window)`."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (tenant_id, session_key, tool_name, args_sha256)
        with self._lock:
            dq = self._calls.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_identical_calls:
                return False, len(dq)
            dq.append(now)
            if len(self._calls) > 10000:
                for stale in [k for k, v in self._calls.items() if not v or v[-1] <= cutoff]:
                    del self._calls[stale]
            return True, len(dq)


DEFAULT_STARTER_RULES: List[Dict[str, Any]] = [
    {
        "priority": 10,
        "name": "Hold destructive SQL statements",
        "tool_pattern": "*",
        "arg_conditions": [
            {
                "path": "*",
                "op": "regex",
                "value": (
                    r"(?i)\bDROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW|MATERIALIZED|INDEX|COLUMN|ROLE|USER|FUNCTION|TRIGGER|SEQUENCE|TYPE|EXTENSION|OWNED)\b"
                    r"|\bTRUNCATE\s+TABLE\b|(?:^|;)\s*TRUNCATE\s+\S"
                    r"|\bDELETE\s+FROM\b"
                    r"|\bUPDATE\s+\S+\s+SET\b(?![\s\S]*\bWHERE\b)"
                ),
            }
        ],
        "action": "REQUIRE_APPROVAL",
        "timeout_seconds": 180,
    },
    {
        "priority": 20,
        "name": "Hold destructive or irreversible tool names",
        "tool_pattern": "re:(?i)^(delete|drop|destroy|terminate|wipe|purge|refund|transfer|wire|send_email|publish)_?",
        "arg_conditions": [],
        "action": "REQUIRE_APPROVAL",
        "timeout_seconds": 180,
    },
]
