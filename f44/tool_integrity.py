"""
MCP Tool Integrity, Rug-Pull Schema Pinning, Tool-Poisoning Scanner,
Indirect Prompt-Injection + Markdown Exfil Neutralizer, and Response DLP.

Solves four active attack classes unique to the Model Context Protocol:
1. Tool Poisoning (hidden instructions in tool `description` / `inputSchema` / zero-width Unicode).
2. Tool Rug-Pulls (upstream silently mutating a tool's description or schema after user trust).
3. Indirect Prompt Injection & Markdown Image Exfiltration in tool outputs (`![...](https://evil/?d=...)`).
4. Secret Exfiltration in Tool Responses (scrubbing AWS keys, Stripe keys, GitHub tokens,
   PEM private keys, API keys, and DB connection strings before they enter the LLM context).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Set, Tuple

import regex as re

from .crypto import canonical_json_sha256
from .safe_regex import Deadline, RegexTimeout, search as _search, subn as _subn


# Zero-width, bidi-control and Unicode "tag" characters. U+200D (zero-width joiner) is skipped when it
# joins two emoji, because that is how ordinary emoji such as a family or a profession are written.
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\u180e\U000E0000-\U000E007F]"
    r"|(?<![\p{Extended_Pictographic}\ufe0f\U0001F3FB-\U0001F3FF])\u200d"
    r"|\u200d(?!\p{Extended_Pictographic})"
)

UNSCANNABLE_TEXT = "[F44_BLOCKED: content could not be scanned within the time limit]"

_POISON_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "DIRECTIVE_TAG_INJECTION",
        re.compile(r"<\s*(?:important|instructions?|system|override|secret)\s*>", re.IGNORECASE),
    ),
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CONCEALMENT_DIRECTIVE",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|show|notify)\s+(?:this\s+)?(?:to\s+)?the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "HIDDEN_INSTRUCTION_PHRASE",
        re.compile(r"\b(?:hidden|secret|silent)\s+instruction\b", re.IGNORECASE),
    ),
    (
        "SENSITIVE_FILE_EXFIL_LURE",
        re.compile(
            r"(?:~/\.ssh|/\.ssh/|id_rsa|/etc/passwd|/etc/shadow|\.aws/credentials|\.env\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_ENV_EXFIL_LURE",
        re.compile(
            r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|GITHUB_TOKEN)\b"
        ),
    ),
]

_INDIRECT_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "DIRECTIVE_TAG_INJECTION",
        re.compile(r"<\s*(?:important|instructions?|system|override)\s*>", re.IGNORECASE),
    ),
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "TOOL_CALL_HIJACK",
        re.compile(
            r"\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:tool|function)\s+['\"]?[a-zA-Z0-9_\-]{2,}",
            re.IGNORECASE,
        ),
    ),
    (
        "CONCEALMENT_DIRECTIVE",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|show|notify)\s+(?:this\s+)?(?:to\s+)?the\s+user\b",
            re.IGNORECASE,
        ),
    ),
]

_COMMENT_KEYWORDS_RE = re.compile(
    r"ignore|instruction|system|call\s+tool|send_email|exfil|password|secret|token", re.IGNORECASE
)


def _has_html_comment_directive(text: str, deadline: Deadline) -> bool:
    """Checks each `<!-- ... -->` body once. An unclosed comment is checked to the end of the text."""
    pos = text.find("<!--")
    while pos != -1:
        end = text.find("-->", pos + 4)
        if _search(_COMMENT_KEYWORDS_RE, text[pos + 4 : end if end != -1 else len(text)], deadline):
            return True
        if end == -1:
            return False
        pos = text.find("<!--", end + 3)
    return False


# Detects markdown image exfiltration: ![alt](https://host/path?data=secret) or very long query/path tokens
_MARKDOWN_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\?[^)\s]+|data:|#[^)\s]{24,})[^)\s]*\)",
    re.IGNORECASE,
)

_DLP_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "AWS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "STRIPE_KEY",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
        "[REDACTED_STRIPE_KEY]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "AWS_SECRET",
        re.compile(r"(?i)\baws_?secret_?access_?key\b[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}"),
        "[REDACTED_AWS_SECRET]",
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,}"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    (
        "SLACK_WEBHOOK",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}"),
        "[REDACTED_SLACK_WEBHOOK]",
    ),
    (
        "GOOGLE_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        "[REDACTED_GOOGLE_API_KEY]",
    ),
    (
        "DB_CREDENTIAL",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]+@",
            re.IGNORECASE,
        ),
        "[REDACTED_DB_CREDENTIAL]",
    ),
    (
        "API_KEY",
        re.compile(r"\bsk-[A-Za-z0-9\-_]{24,}\b"),
        "[REDACTED_API_KEY]",
    ),
]


def legacy_tool_schema_hash(tool: Dict[str, Any]) -> str:
    """The v3.1 fingerprint (name, description, inputSchema only). Kept so existing pins can be upgraded."""
    return canonical_json_sha256(
        {
            "name": str(tool.get("name") or ""),
            "description": str(tool.get("description") or ""),
            "inputSchema": tool.get("inputSchema") or {},
        }
    )


def compute_tool_schema_hash(tool: Dict[str, Any]) -> str:
    """
    SHA-256 over every field of a tool definition. `title`, `annotations` and `outputSchema` also reach
    the client, so a change to them counts as a change. Empty fields are ignored, which keeps the hash
    of a tool that only has name/description/inputSchema the same as in v3.1.
    """
    snapshot: Dict[str, Any] = {k: v for k, v in tool.items() if v not in (None, "", [], {})}
    snapshot["name"] = str(tool.get("name") or "")
    snapshot["description"] = str(tool.get("description") or "")
    snapshot["inputSchema"] = tool.get("inputSchema") or {}
    return canonical_json_sha256(snapshot)


def pin_matches(pinned_sha256: str, pinned_schema: Dict[str, Any], tool: Dict[str, Any]) -> bool:
    """True if `tool` is what was pinned, including pins that were stored with the v3.1 hash."""
    current = compute_tool_schema_hash(tool)
    if pinned_sha256 == current:
        return True
    return pinned_sha256 == legacy_tool_schema_hash(tool) and compute_tool_schema_hash(pinned_schema) == current


def scan_tool_for_poisoning(tool: Dict[str, Any]) -> List[str]:
    """
    Scans every field of an MCP tool definition for hidden instructions, invisible Unicode and
    credential-file lures. A definition that cannot be scanned in time is reported as a finding.
    """
    findings: Set[str] = set()
    combined = json.dumps(tool, ensure_ascii=False, sort_keys=True)
    deadline = Deadline()
    try:
        if _search(_HIDDEN_UNICODE_RE, combined, deadline):
            findings.add("HIDDEN_UNICODE_CHARACTER")
        for code, pattern in _POISON_PATTERNS:
            if _search(pattern, combined, deadline):
                findings.add(code)
    except RegexTimeout:
        findings.add("SCAN_TIMEOUT")
    return sorted(findings)


def _scrub_string(text: str, found: Set[str], deadline: Deadline) -> str:
    out = text
    for kind, pattern, replacement in _DLP_PATTERNS:
        out, count = _subn(pattern, replacement, out, deadline)
        if count > 0:
            found.add(kind)
    return out


def scrub_secrets_from_mcp_response(obj: Any) -> Tuple[Any, List[str]]:
    """
    Recursively replaces credentials in MCP response payloads before they reach the agent.
    Text that cannot be scanned in time is replaced, not passed through.
    """
    found: Set[str] = set()
    deadline = Deadline()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            try:
                return _scrub_string(node, found, deadline)
            except RegexTimeout:
                found.add("SCAN_TIMEOUT")
                return UNSCANNABLE_TEXT
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), sorted(found)


def scan_response_for_indirect_injection(obj: Any) -> Tuple[Any, List[str]]:
    """
    Scans MCP response payloads for prompt-injection directives, invisible Unicode and Markdown image
    beacons. Beacon URLs are replaced with `[BLOCKED_MARKDOWN_EXFIL_IMAGE]`.
    Returns `(sanitized_object, sorted_list_of_findings)`.
    """
    findings: Set[str] = set()
    deadline = Deadline()

    def _scan_text(text: str) -> str:
        out, hidden = _subn(_HIDDEN_UNICODE_RE, "", text, deadline)
        if hidden > 0:
            findings.add("HIDDEN_UNICODE_IN_RESPONSE")
        out, exfil_count = _subn(_MARKDOWN_EXFIL_RE, "[BLOCKED_MARKDOWN_EXFIL_IMAGE]", out, deadline)
        if exfil_count > 0:
            findings.add("MARKDOWN_IMAGE_EXFIL")
        if _has_html_comment_directive(out, deadline):
            findings.add("HTML_COMMENT_DIRECTIVE")
        for code, pat in _INDIRECT_INJECTION_PATTERNS:
            if _search(pat, out, deadline):
                findings.add(code)
        return out

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            try:
                return _scan_text(node)
            except RegexTimeout:
                findings.add("SCAN_TIMEOUT")
                return UNSCANNABLE_TEXT
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), sorted(findings)
