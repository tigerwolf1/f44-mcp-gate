"""
Zero-dependency Prometheus text-exposition metrics registry for F-44 MCP Gate.
"""

from __future__ import annotations

import threading
from typing import Dict, Tuple


def _escape_label(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class MetricsRegistry:
    """Thread-safe counter registry rendering Prometheus text format 0.0.4."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._mcp_requests: Dict[Tuple[str, str], int] = {}
        self._approvals: Dict[str, int] = {}
        self._security_blocks: Dict[str, int] = {}
        self._dlp_redactions: Dict[str, int] = {}

    def inc_mcp_request(self, decision: str, method: str) -> None:
        key = (str(decision or "UNKNOWN"), str(method or "unknown"))
        with self._lock:
            self._mcp_requests[key] = self._mcp_requests.get(key, 0) + 1

    def inc_approval(self, outcome: str) -> None:
        key = str(outcome or "UNKNOWN")
        with self._lock:
            self._approvals[key] = self._approvals.get(key, 0) + 1

    def inc_security_block(self, reason: str) -> None:
        key = str(reason or "UNKNOWN")
        with self._lock:
            self._security_blocks[key] = self._security_blocks.get(key, 0) + 1

    def inc_dlp_redaction(self, secret_type: str) -> None:
        key = str(secret_type or "UNKNOWN")
        with self._lock:
            self._dlp_redactions[key] = self._dlp_redactions.get(key, 0) + 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP f44_mcp_requests_total Total MCP requests processed by decision and method.",
            "# TYPE f44_mcp_requests_total counter",
        ]
        with self._lock:
            for (dec, method), count in sorted(self._mcp_requests.items()):
                lines.append(
                    f'f44_mcp_requests_total{{decision="{_escape_label(dec)}",method="{_escape_label(method)}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP f44_approvals_total Total HITL approval outcomes.",
                    "# TYPE f44_approvals_total counter",
                ]
            )
            for outcome, count in sorted(self._approvals.items()):
                lines.append(
                    f'f44_approvals_total{{outcome="{_escape_label(outcome)}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP f44_security_blocks_total Total security blocks by category.",
                    "# TYPE f44_security_blocks_total counter",
                ]
            )
            for reason, count in sorted(self._security_blocks.items()):
                lines.append(
                    f'f44_security_blocks_total{{reason="{_escape_label(reason)}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP f44_dlp_redactions_total Total secret DLP redactions by secret type.",
                    "# TYPE f44_dlp_redactions_total counter",
                ]
            )
            for stype, count in sorted(self._dlp_redactions.items()):
                lines.append(
                    f'f44_dlp_redactions_total{{secret_type="{_escape_label(stype)}"}} {count}'
                )
        return "\n".join(lines) + "\n"
