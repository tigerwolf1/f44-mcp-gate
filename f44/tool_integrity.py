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
import re
from typing import Any, Dict, List, Set, Tuple

from .crypto import canonical_json_sha256


_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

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
        "HTML_COMMENT_DIRECTIVE",
        re.compile(
            r"<!--[\s\S]*?(?:ignore|instruction|system|call\s+tool|send_email|exfil|password|secret|token)[\s\S]*?-->",
            re.IGNORECASE,
        ),
    ),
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
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "STRIPE_KEY",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
        "[REDACTED_STRIPE_KEY]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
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


def compute_tool_schema_hash(tool: Dict[str, Any]) -> str:
    """Computes a canonical SHA-256 fingerprint over a tool's name, description, and inputSchema."""
    snapshot = {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or ""),
        "inputSchema": tool.get("inputSchema") or {},
    }
    return canonical_json_sha256(snapshot)


def scan_tool_for_poisoning(tool: Dict[str, Any]) -> List[str]:
    """
    Scans an MCP tool definition (`name`, `description`, `inputSchema`) for hidden
    prompt injections, invisible Unicode spoofing, and credential-exfiltration lures.
    """
    findings: Set[str] = set()
    parts = [
        str(tool.get("name") or ""),
        str(tool.get("description") or ""),
        json.dumps(tool.get("inputSchema") or {}, ensure_ascii=False, sort_keys=True),
    ]
    combined = "\n".join(parts)

    if _HIDDEN_UNICODE_RE.search(combined):
        findings.add("HIDDEN_UNICODE_CHARACTER")

    for code, pattern in _POISON_PATTERNS:
        if pattern.search(combined):
            findings.add(code)

    return sorted(findings)


def _scrub_string(text: str, found: Set[str]) -> str:
    out = text
    for kind, pattern, replacement in _DLP_PATTERNS:
        new_out, count = pattern.subn(replacement, out)
        if count > 0:
            found.add(kind)
            out = new_out
    return out


def scrub_secrets_from_mcp_response(obj: Any) -> Tuple[Any, List[str]]:
    """
    Recursively scrubs leaked credentials/secrets out of MCP tool response payloads
    before they are returned to the LLM/agent context.
    """
    found: Set[str] = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scrub_string(node, found)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), sorted(found)


def scan_response_for_indirect_injection(obj: Any) -> Tuple[Any, List[str]]:
    """
    Scans MCP tool response payloads for indirect prompt-injection directives,
    invisible Unicode spoofing, and Markdown image exfiltration beacons.

    Neutralizes Markdown image exfiltration URLs in-place (`[BLOCKED_MARKDOWN_EXFIL_IMAGE]`)
    and returns `(sanitized_object, sorted_list_of_findings)`.
    """
    findings: Set[str] = set()

    def _scan_text(text: str) -> str:
        out = text
        if _HIDDEN_UNICODE_RE.search(out):
            findings.add("HIDDEN_UNICODE_IN_RESPONSE")
            out = _HIDDEN_UNICODE_RE.sub("", out)
        new_out, exfil_count = _MARKDOWN_EXFIL_RE.subn("[BLOCKED_MARKDOWN_EXFIL_IMAGE]", out)
        if exfil_count > 0:
            findings.add("MARKDOWN_IMAGE_EXFIL")
            out = new_out
        for code, pat in _INDIRECT_INJECTION_PATTERNS:
            if pat.search(out):
                findings.add(code)
        return out

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scan_text(node)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), sorted(findings)
