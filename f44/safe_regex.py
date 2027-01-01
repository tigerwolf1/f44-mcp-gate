"""
Regex matching with a time limit.

Workspace admins supply their own policy regexes and MCP servers supply the text that gets
scanned, so a slow pattern/text pair could otherwise stall the single event loop that serves
every workspace. Python's `re` cannot be interrupted; the `regex` package can.
"""

from __future__ import annotations

import time
from typing import Optional

import regex

POLICY_MATCH_TIMEOUT_SECONDS = 0.25
SCAN_TIMEOUT_SECONDS = 1.0


class RegexTimeout(RuntimeError):
    """Matching did not finish inside its time limit. Callers must treat this as 'not safe'."""


class Deadline:
    """One time budget shared by every pattern run over a single message."""

    def __init__(self, seconds: float = SCAN_TIMEOUT_SECONDS) -> None:
        self._end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise RegexTimeout("scan time limit reached")
        return left


def compile_or_raise(pattern: str) -> "regex.Pattern[str]":
    """Compiles a user-supplied pattern. Raises ValueError with a readable message if it is invalid."""
    try:
        return regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc


def search(pattern: "regex.Pattern[str] | str", text: str, deadline: Optional[Deadline] = None) -> bool:
    compiled = regex.compile(pattern) if isinstance(pattern, str) else pattern
    limit = deadline.remaining() if deadline is not None else POLICY_MATCH_TIMEOUT_SECONDS
    try:
        return compiled.search(text, timeout=limit) is not None
    except TimeoutError as exc:
        raise RegexTimeout("match time limit reached") from exc


def subn(pattern: "regex.Pattern[str]", repl: str, text: str, deadline: Deadline) -> "tuple[str, int]":
    try:
        return pattern.subn(repl, text, timeout=deadline.remaining())
    except TimeoutError as exc:
        raise RegexTimeout("match time limit reached") from exc
