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
import re
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple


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


def _matches_condition(arguments: Dict[str, Any], cond: Dict[str, Any]) -> bool:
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
    else:
        found, actual = _resolve_arg_path(arguments, path)

    if op == "exists":
        return found if expected is not False else (not found)
    if not found:
        return False

    if op == "regex":
        try:
            return re.search(str(expected or ""), str(actual)) is not None
        except re.error:
            return False
    if op == "contains":
        return str(expected or "").lower() in str(actual).lower()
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
            return re.search(pat[3:], tool_name) is not None
        except re.error:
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
        if not matches_tool_pattern(tool_name, str(rule.get("tool_pattern", "*"))):
            continue
        conditions = rule.get("arg_conditions") or []
        if conditions and not all(_matches_condition(arguments, c) for c in conditions):
            continue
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
                "value": r"(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM)\b",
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
