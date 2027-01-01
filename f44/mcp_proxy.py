"""
Transparent Drop-In MCP Reverse Proxy Engine (`f44/mcp_proxy.py` v3.1).

Defenses enforced on every MCP call (Streamable HTTP 2025-03-26 & Legacy SSE 2024-11-05):
  1. Scoped SHA-256 proxy bearer token + rate limit
  2. Instant Kill Switch (tenant or server)                 [-32005 KILL_SWITCH_ACTIVE]
  3. Idempotency Replay Guard                               [-32006 REPLAY_DETECTED]
  4. Tool-Poisoning Scanner & Rug-Pull Schema Pinning       [-32008 TOOL_SCHEMA_DRIFT]
  5. Runaway Loop Guard                                     [-32007 LOOP_DETECTED]
  6. Deterministic Policy Engine                            [-32001 POLICY_DENIED]
  7. Anti-Salami-Slicing Cumulative Argument Budgets        [-32010 BUDGET_LIMIT_EXCEEDED / HOLD]
  8. Lethal-Trifecta Session Taint Auto-Escalation          [HOLD via Slack / Dashboard]
  9. Synchronous Slack/Webhook Approval Hold                [-32003 / -32004 / -32005]
 10. DNS-Rebinding-Proof PinnedIPTransport + Vaulted Header Injection
 11. Indirect Prompt-Injection + Markdown Image Exfil Neutralizer + Response Secret DLP
 12. Per-Tenant Tamper-Evident HMAC-SHA256 Audit Chain + Prometheus Metrics
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import fnmatch
import json
import math
import os
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
import httpx

from .approvals import ApprovalCoordinator
from .crypto import SecretVault, canonical_json_sha256, sha256_hex
from .db import Database
from .metrics import MetricsRegistry
from .policy import RunawayLoopGuard, evaluate_policy, filter_tools_list, matches_tool_pattern
from .security import (
    PinnedIPTransport,
    SlidingWindowRateLimiter,
    SsrfBlockedError,
    assert_safe_upstream_url,
    public_base_url,
    redact_sensitive_data,
)
from .sse import SseEventTooLarge, encode_message, iter_sse_events
from .tool_integrity import (
    compute_tool_schema_hash,
    pin_matches,
    scan_response_for_indirect_injection,
    scan_tool_for_poisoning,
    scrub_secrets_from_mcp_response,
)

# Largest upstream JSON body or single SSE event the proxy will buffer for inspection.
MAX_UPSTREAM_BYTES = int(os.environ.get("F44_MAX_UPSTREAM_BYTES", str(10 * 1024 * 1024)))

ERR_HEADER_MISMATCH = -32020  # defined by MCP 2026-07-28
ERR_POLICY_DENIED = -32001
ERR_APPROVAL_DENIED = -32003
ERR_APPROVAL_TIMED_OUT = -32004
ERR_KILL_SWITCH_ACTIVE = -32005
ERR_REPLAY_DETECTED = -32006
ERR_LOOP_DETECTED = -32007
ERR_TOOL_SCHEMA_DRIFT = -32008
ERR_UPSTREAM_ERROR = -32009
ERR_BUDGET_LIMIT_EXCEEDED = -32010

# Untrusted external data readers that mark a session `UNTRUSTED_DATA`
UNTRUSTED_SOURCE_TOOL_PATTERNS = (
    "fetch_*",
    "web_*",
    "browse_*",
    "read_email*",
    "read_issue*",
    "get_webpage*",
    "search_web*",
)

# Read-only tool patterns exempt from Lethal-Trifecta escalation on UNTRUSTED_DATA
READ_ONLY_TOOL_PATTERNS = (
    "read_*",
    "list_*",
    "get_*",
    "search_*",
    "fetch_*",
    "web_*",
    "browse_*",
)


def _jsonrpc_error(
    rpc_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": err}


def _header_mismatch(request: Request, body: Any) -> str:
    """
    Policies are applied to the JSON body. If the Mcp-Method / Mcp-Name headers name something else, a
    server or load balancer that routes on headers could run a different tool, so the call is refused.
    """
    method_hdr, name_hdr = request.headers.get("mcp-method"), request.headers.get("mcp-name")
    if method_hdr is None and name_hdr is None:
        return ""
    if not isinstance(body, dict):
        return "Mcp-Method and Mcp-Name cannot be used with a batch."
    if method_hdr is not None and method_hdr != str(body.get("method") or ""):
        return "Mcp-Method does not match the request body."
    if name_hdr is not None:
        if name_hdr.startswith("=?base64?") and name_hdr.endswith("?="):
            try:
                name_hdr = base64.b64decode(name_hdr[9:-2], validate=True).decode("utf-8")
            except ValueError:
                return "Mcp-Name is not valid base64."
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        if name_hdr not in (params.get("name"), params.get("uri"), params.get("taskId")):
            return "Mcp-Name does not match the request body."
    return ""


def _extract_numeric_arg(arguments: Dict[str, Any], arg_path: str) -> Optional[float]:
    """
    Returns the amount to meter, None if the argument is absent, or NaN if it is present but cannot be
    metered (text, NaN, infinity, or a negative number, which would otherwise refund the budget).
    """
    if arg_path == "__count__":
        return 1.0
    cur: Any = arguments
    for seg in arg_path.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return None
    try:
        amount = float(cur)
    except (TypeError, ValueError, OverflowError):
        return math.nan
    return amount if math.isfinite(amount) and amount >= 0 else math.nan


def is_untrusted_reader_tool(tool_name: str) -> bool:
    lname = tool_name.lower()
    return any(fnmatch.fnmatchcase(lname, pat) for pat in UNTRUSTED_SOURCE_TOOL_PATTERNS)


def is_read_only_tool(tool_name: str) -> bool:
    lname = tool_name.lower()
    return any(fnmatch.fnmatchcase(lname, pat) for pat in READ_ONLY_TOOL_PATTERNS)


@dataclass
class _UpstreamContext:
    """What is needed to inspect a message coming back from an upstream server."""

    tenant: Dict[str, Any]
    server: Dict[str, Any]
    token_row: Dict[str, Any]
    session_key: str
    rules: List[Dict[str, Any]]
    error_id: Any = None
    tools_by_id: Dict[str, str] = field(default_factory=dict)
    is_shared_stream: bool = False


class McpReverseProxy:
    def __init__(
        self,
        *,
        db: Database,
        vault: SecretVault,
        approvals: ApprovalCoordinator,
        rate_limiter: SlidingWindowRateLimiter,
        loop_guard: RunawayLoopGuard,
        metrics: Optional[MetricsRegistry] = None,
        upstream_client: Optional[httpx.AsyncClient] = None,
        allow_private_upstreams_override: Optional[bool] = None,
    ):
        self.db = db
        self.vault = vault
        self.approvals = approvals
        self.rate_limiter = rate_limiter
        self.loop_guard = loop_guard
        self.metrics = metrics
        self._upstream_client = upstream_client
        self.hold_stream_after_seconds = float(os.environ.get("F44_HOLD_STREAM_AFTER_SECONDS", "5"))
        self.keepalive_seconds = float(os.environ.get("F44_KEEPALIVE_SECONDS", "15"))
        self._abandoned: Set["asyncio.Task[Response]"] = set()
        # Legacy SSE replies arrive on a different connection from the call, so remember recent tool names.
        self._recent_tools: "OrderedDict[Tuple[str, str], str]" = OrderedDict()
        self._allow_private_override = allow_private_upstreams_override

    def _get_client(self, timeout_s: "float | httpx.Timeout" = 60.0) -> Tuple[httpx.AsyncClient, bool]:
        if self._upstream_client is not None:
            return self._upstream_client, False
        transport = PinnedIPTransport(
            allow_private=self._allow_private_override,
            check_dns=True,
        )
        return httpx.AsyncClient(transport=transport, timeout=timeout_s, follow_redirects=False), True

    def _authenticate(
        self,
        *,
        tenant_slug: str,
        server_slug: str,
        authorization: Optional[str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail="MISSING_PROXY_TOKEN: Pass Authorization: Bearer f44_tok_... header.",
            )
        raw_token = authorization.removeprefix("Bearer ").strip()
        token_row = self.db.lookup_proxy_token_by_hash(sha256_hex(raw_token))
        if token_row is None:
            raise HTTPException(status_code=401, detail="INVALID_OR_REVOKED_PROXY_TOKEN.")

        tenant = self.db.get_tenant_by_slug(tenant_slug)
        if tenant is None or str(tenant["id"]) != str(token_row["tenant_id"]):
            raise HTTPException(
                status_code=403, detail="TENANT_ACCESS_DENIED: Token does not belong to this workspace."
            )

        server = self.db.get_upstream_server_by_slug(str(tenant["id"]), server_slug)
        if server is None:
            raise HTTPException(
                status_code=404, detail=f"MCP_SERVER_NOT_FOUND: '{server_slug}' not found."
            )

        bound_server = token_row.get("server_id")
        if bound_server and str(bound_server) != str(server["id"]):
            raise HTTPException(
                status_code=403,
                detail="TOKEN_SERVER_SCOPE_DENIED: This token is restricted to a different MCP server.",
            )

        rl_limit = max(1, int(token_row.get("rate_limit_per_min") or 120))
        allowed, retry_after = self.rate_limiter.check(
            key=str(token_row["id"]),
            bucket="mcp_proxy",
            limit=rl_limit,
            window_seconds=60.0,
        )
        if not allowed:
            if self.metrics:
                self.metrics.inc_security_block("RATE_LIMIT")
            raise HTTPException(
                status_code=429,
                detail=f"RATE_LIMIT_EXCEEDED: Token exceeded {rl_limit} req/min. Retry after {retry_after}s.",
            )

        self.db.touch_proxy_token(str(tenant["id"]), str(token_row["id"]))
        return tenant, server, token_row

    def _build_upstream_headers(
        self, request: Request, tenant_id: str, server: Dict[str, Any]
    ) -> Dict[str, str]:
        hdrs: Dict[str, str] = {
            "Content-Type": request.headers.get("content-type", "application/json"),
            "Accept": request.headers.get("accept", "application/json, text/event-stream"),
        }
        for passthrough in ("mcp-session-id", "mcp-protocol-version", "last-event-id"):
            val = request.headers.get(passthrough)
            if val:
                hdrs[passthrough] = val
        # MCP 2026-07-28 repeats the method, tool name and marked arguments in headers.
        # `_header_mismatch` has already checked method and name against the body the policy was applied to.
        for name, val in request.headers.items():
            if name in ("mcp-method", "mcp-name") or name.startswith("mcp-param-"):
                hdrs[name] = val
        enc = str(server.get("encrypted_headers") or "")
        if enc:
            vaulted = self.vault.decrypt_json(enc, aad=tenant_id)
            for k, v in vaulted.items():
                hdrs[str(k)] = str(v)
        return hdrs

    def _validate_upstream(self, url: str) -> str:
        if self._allow_private_override is True:
            safe_url, _, _ = assert_safe_upstream_url(url, allow_private=True, check_dns=False)
            return safe_url
        safe_url, _, _ = assert_safe_upstream_url(url, check_dns=True)
        return safe_url

    def _is_killed(self, tenant: Dict[str, Any], server: Dict[str, Any]) -> bool:
        fresh_tenant = self.db.get_tenant_by_id(str(tenant["id"])) or tenant
        fresh_server = self.db.get_upstream_server_by_id(str(tenant["id"]), str(server["id"])) or server
        return bool(fresh_tenant.get("kill_switch_active")) or bool(fresh_server.get("kill_switch_active"))

    def _process_tools_list_result(
        self,
        *,
        tenant_id: str,
        server: Dict[str, Any],
        token_row: Dict[str, Any],
        rules: List[Dict[str, Any]],
        rpc_resp: Dict[str, Any],
    ) -> Dict[str, Any]:
        result = rpc_resp.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return rpc_resp

        raw_tools: List[Dict[str, Any]] = result["tools"]
        pin_enabled = bool(server.get("pin_tool_schemas", 1))
        block_poison = bool(server.get("block_poisoned_tools", 1))
        safe_tools: List[Dict[str, Any]] = []

        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name") or "")
            if not tool_name:
                continue
            schema_hash = compute_tool_schema_hash(tool)
            findings = scan_tool_for_poisoning(tool) if block_poison else []

            if findings:
                if self.metrics:
                    self.metrics.inc_security_block("TOOL_POISONING")
                self.db.upsert_pinned_tool_schema(
                    tenant_id=tenant_id,
                    server_id=str(server["id"]),
                    tool_name=tool_name,
                    schema_sha256=schema_hash,
                    status="QUARANTINED",
                    findings=findings,
                    last_seen_schema=tool,
                    overwrite_hash=False,
                )
                self.db.append_audit_log(
                    vault=self.vault,
                    tenant_id=tenant_id,
                    server_id=str(server["id"]),
                    proxy_token_id=str(token_row["id"]),
                    mcp_method="tools/list",
                    tool_name=tool_name,
                    args_sha256=schema_hash,
                    decision="QUARANTINED",
                    reason=f"TOOL_POISONING_BLOCKED: {','.join(findings)}",
                )
                continue

            if pin_enabled:
                pinned = self.db.get_pinned_tool_schema(tenant_id, str(server["id"]), tool_name)
                if pinned is None:
                    self.db.upsert_pinned_tool_schema(
                        tenant_id=tenant_id,
                        server_id=str(server["id"]),
                        tool_name=tool_name,
                        schema_sha256=schema_hash,
                        status="PINNED",
                        findings=[],
                        last_seen_schema=tool,
                        overwrite_hash=True,
                    )
                elif str(pinned["status"]) == "QUARANTINED":
                    # Still blocked, but keep the latest definition so an admin reviews what is live now.
                    self.db.upsert_pinned_tool_schema(
                        tenant_id=tenant_id,
                        server_id=str(server["id"]),
                        tool_name=tool_name,
                        schema_sha256=str(pinned["schema_sha256"]),
                        status="QUARANTINED",
                        findings=json.loads(pinned.get("findings_json") or "[]"),
                        last_seen_schema=tool,
                        overwrite_hash=False,
                    )
                    continue
                elif not pin_matches(
                    str(pinned["schema_sha256"]), json.loads(pinned.get("last_seen_schema_json") or "{}"), tool
                ):
                    if self.metrics:
                        self.metrics.inc_security_block("TOOL_RUG_PULL")
                    self.db.upsert_pinned_tool_schema(
                        tenant_id=tenant_id,
                        server_id=str(server["id"]),
                        tool_name=tool_name,
                        schema_sha256=str(pinned["schema_sha256"]),
                        status="DRIFTED",
                        findings=["SCHEMA_MUTATED_AFTER_PIN"],
                        last_seen_schema=tool,
                        overwrite_hash=False,
                    )
                    self.db.append_audit_log(
                        vault=self.vault,
                        tenant_id=tenant_id,
                        server_id=str(server["id"]),
                        proxy_token_id=str(token_row["id"]),
                        mcp_method="tools/list",
                        tool_name=tool_name,
                        args_sha256=schema_hash,
                        decision="QUARANTINED",
                        reason=f"TOOL_RUG_PULL_DETECTED: expected={str(pinned['schema_sha256'])[:12]} got={schema_hash[:12]}",
                    )
                    continue
                elif str(pinned["status"]) == "DRIFTED":
                    continue  # calls to it stay blocked until an admin re-pins, so do not advertise it
                elif str(pinned["schema_sha256"]) != schema_hash:
                    # Same tool, pinned with the v3.1 hash: store the new hash.
                    self.db.upsert_pinned_tool_schema(
                        tenant_id=tenant_id,
                        server_id=str(server["id"]),
                        tool_name=tool_name,
                        schema_sha256=schema_hash,
                        status="PINNED",
                        findings=[],
                        last_seen_schema=tool,
                        overwrite_hash=True,
                    )

            safe_tools.append(tool)

        allowed_tools = token_row.get("allowed_tools") or None
        filtered = filter_tools_list(safe_tools, rules=rules, allowed_tools=allowed_tools)
        out = dict(rpc_resp)
        new_res = dict(result)
        new_res["tools"] = filtered
        out["result"] = new_res
        return out

    async def _gate_single_message(
        self,
        *,
        msg: Dict[str, Any],
        tenant: Dict[str, Any],
        server: Dict[str, Any],
        token_row: Dict[str, Any],
        session_key: str,
        idempotency_key: Optional[str],
        dashboard_url: str,
    ) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
        t0 = time.perf_counter()
        tenant_id = str(tenant["id"])
        server_id = str(server["id"])
        token_id = str(token_row["id"])
        rpc_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool_name = str(params.get("name") or "") if method == "tools/call" else ""
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        args_sha256 = (
            canonical_json_sha256(
                {
                    "tenant": tenant_id,
                    "server": server_id,
                    "tool": tool_name,
                    "arguments": arguments,
                }
            )
            if method == "tools/call"
            else ""
        )

        meta: Dict[str, Any] = {
            "started_at": t0,
            "method": method,
            "tool_name": tool_name,
            "arguments": arguments,
            "args_sha256": args_sha256,
            "approval_id": "",
            "decision": "ALLOW",
            "reason": "PASSED",
            "budget_entries": [],
            "budget_reservation_ids": [],
        }

        # 1. Kill switch
        if self._is_killed(tenant, server):
            elapsed = (time.perf_counter() - t0) * 1000.0
            reason = "KILL_SWITCH_ACTIVE: Emergency kill switch is engaged for this workspace or server."
            if self.metrics:
                self.metrics.inc_security_block("KILL_SWITCH")
                self.metrics.inc_mcp_request("DENY", method)
            self.db.append_audit_log(
                vault=self.vault,
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                mcp_method=method,
                tool_name=tool_name,
                args_sha256=args_sha256,
                decision="DENY",
                reason=reason,
                latency_ms=elapsed,
            )
            return _jsonrpc_error(rpc_id, ERR_KILL_SWITCH_ACTIVE, reason), meta

        if method != "tools/call":
            return None, meta

        # 2. Idempotency replay guard
        if idempotency_key:
            key_hash = sha256_hex(f"{server_id}:{idempotency_key}")
            if not self.db.consume_idempotency_key(tenant_id, key_hash):
                elapsed = (time.perf_counter() - t0) * 1000.0
                reason = "REPLAY_DETECTED: Duplicate X-Idempotency-Key rejected."
                if self.metrics:
                    self.metrics.inc_security_block("REPLAY")
                    self.metrics.inc_mcp_request("DENY", method)
                self.db.append_audit_log(
                    vault=self.vault,
                    tenant_id=tenant_id,
                    server_id=server_id,
                    proxy_token_id=token_id,
                    mcp_method=method,
                    tool_name=tool_name,
                    args_sha256=args_sha256,
                    decision="DENY",
                    reason=reason,
                    latency_ms=elapsed,
                )
                return _jsonrpc_error(rpc_id, ERR_REPLAY_DETECTED, reason), meta

        # 3. Rug-Pull / Quarantined Tool Schema Check
        pinned = self.db.get_pinned_tool_schema(tenant_id, server_id, tool_name)
        if pinned is not None and str(pinned["status"]) in ("DRIFTED", "QUARANTINED"):
            elapsed = (time.perf_counter() - t0) * 1000.0
            reason = f"TOOL_SCHEMA_{pinned['status']}: Tool '{tool_name}' is blocked pending admin review/re-pin."
            if self.metrics:
                self.metrics.inc_security_block("TOOL_SCHEMA_DRIFT")
                self.metrics.inc_mcp_request("DENY", method)
            self.db.append_audit_log(
                vault=self.vault,
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                mcp_method=method,
                tool_name=tool_name,
                args_sha256=args_sha256,
                decision="DENY",
                reason=reason,
                latency_ms=elapsed,
            )
            return _jsonrpc_error(rpc_id, ERR_TOOL_SCHEMA_DRIFT, reason), meta

        # 4. Runaway Loop Guard
        ok_loop, loop_count = self.loop_guard.check_and_record(
            tenant_id=tenant_id,
            session_key=session_key,
            tool_name=tool_name,
            args_sha256=args_sha256,
        )
        if not ok_loop:
            elapsed = (time.perf_counter() - t0) * 1000.0
            reason = f"LOOP_DETECTED: Tool '{tool_name}' called identically {loop_count}+ times inside loop window."
            if self.metrics:
                self.metrics.inc_security_block("LOOP_DETECTED")
                self.metrics.inc_mcp_request("DENY", method)
            self.db.append_audit_log(
                vault=self.vault,
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                mcp_method=method,
                tool_name=tool_name,
                args_sha256=args_sha256,
                decision="DENY",
                reason=reason,
                latency_ms=elapsed,
            )
            return _jsonrpc_error(rpc_id, ERR_LOOP_DETECTED, reason), meta

        # 5. Deterministic Policy Evaluation
        rules = self.db.list_policy_rules(tenant_id, server_id=server_id)
        decision = evaluate_policy(
            tool_name=tool_name,
            arguments=arguments,
            rules=rules,
            allowed_tools=token_row.get("allowed_tools") or None,
            default_action=str(server.get("default_action") or "ALLOW"),
            default_timeout_seconds=int(server.get("default_timeout_seconds") or 120),
        )

        eff_action = decision.action
        eff_rule_id = decision.rule_id
        eff_rule_name = decision.rule_name
        eff_reason = decision.reason
        eff_timeout = decision.timeout_seconds

        if eff_action == "DENY":
            elapsed = (time.perf_counter() - t0) * 1000.0
            if self.metrics:
                self.metrics.inc_security_block("POLICY_DENIED")
                self.metrics.inc_mcp_request("DENY", method)
            self.db.append_audit_log(
                vault=self.vault,
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                mcp_method=method,
                tool_name=tool_name,
                args_sha256=args_sha256,
                decision="DENY",
                reason=eff_reason,
                latency_ms=elapsed,
            )
            return (
                _jsonrpc_error(
                    rpc_id,
                    ERR_POLICY_DENIED,
                    f"POLICY_DENIED: {eff_reason}",
                    data={"rule_name": eff_rule_name},
                ),
                meta,
            )

        # 6. Anti-Salami-Slicing Cumulative Argument Budgets (atomic reserve-before-execute)
        budget_rules = self.db.list_budget_rules(tenant_id, server_id=server_id)
        for br in budget_rules:
            if not br.get("enabled", True):
                continue
            if not matches_tool_pattern(tool_name, str(br["tool_pattern"])):
                continue
            arg_path = str(br.get("arg_path") or "__count__")
            val = _extract_numeric_arg(arguments, arg_path)
            if val is None:
                continue
            cap = float(br["max_cumulative_value"])
            meterable = not math.isnan(val)
            if meterable:
                allowed_bgt, res_id, used_val = self.db.reserve_budget_if_within_limit(
                    tenant_id=tenant_id,
                    server_id=server_id,
                    proxy_token_id=token_id,
                    tool_name=tool_name,
                    arg_path=arg_path,
                    amount=val,
                    max_cumulative_value=cap,
                    window_seconds=int(br["window_seconds"]),
                )
            else:
                allowed_bgt, res_id, used_val = False, None, 0.0
            if allowed_bgt and res_id:
                meta["budget_reservation_ids"].append(res_id)
                continue

            # Exceeded budget cap: release any earlier reservations from this call
            for prev_id in meta["budget_reservation_ids"]:
                self.db.release_budget_reservation(tenant_id, prev_id)
            meta["budget_reservation_ids"].clear()

            b_msg = (
                f"BUDGET_LIMIT_EXCEEDED: rule '{br['name']}' "
                f"(cumulative {used_val + val:.2f} > {cap:.2f} over {br['window_seconds']}s)"
                if meterable
                else f"BUDGET_LIMIT_EXCEEDED: rule '{br['name']}' ('{arg_path}' is not a non-negative number, so it cannot be metered)"
            )
            if str(br["action"]).upper() == "DENY":
                elapsed = (time.perf_counter() - t0) * 1000.0
                if self.metrics:
                    self.metrics.inc_security_block("BUDGET_EXCEEDED")
                    self.metrics.inc_mcp_request("DENY", method)
                self.db.append_audit_log(
                    vault=self.vault,
                    tenant_id=tenant_id,
                    server_id=server_id,
                    proxy_token_id=token_id,
                    mcp_method=method,
                    tool_name=tool_name,
                    args_sha256=args_sha256,
                    decision="DENY",
                    reason=b_msg,
                    latency_ms=elapsed,
                )
                return (
                    _jsonrpc_error(
                        rpc_id,
                        ERR_BUDGET_LIMIT_EXCEEDED,
                        b_msg,
                        data={"budget_rule": br["name"], "used": used_val, "requested": val if meterable else None, "limit": cap},
                    ),
                    meta,
                )
            if eff_action == "ALLOW":
                eff_action = "REQUIRE_APPROVAL"
                eff_rule_id = str(br["id"])
                eff_rule_name = (
                    f"budget:{br['name']} ({used_val + val:.2f}/{cap:.2f})" if meterable else f"budget:{br['name']} (unmeterable {arg_path})"
                )
                eff_reason = b_msg
            if meterable:
                # Reached only if a human approves, so the approved amount still counts towards the window.
                meta["budget_entries"].append((arg_path, val))

        # 7. Lethal-Trifecta Session Taint Escalation (checks BOTH session_key AND token-bound taint)
        if bool(server.get("taint_tracking_enabled", 1)) and eff_action == "ALLOW":
            taint_order = {"CLEAN": 0, "UNTRUSTED_DATA": 1, "INJECTION_DETECTED": 2}
            t_sess = self.db.get_session_taint(tenant_id, session_key)
            t_tok = self.db.get_session_taint(tenant_id, f"token:{token_id}")
            lvl_sess = str(t_sess.get("taint_level") or "CLEAN")
            lvl_tok = str(t_tok.get("taint_level") or "CLEAN")
            t_level = lvl_tok if taint_order.get(lvl_tok, 0) > taint_order.get(lvl_sess, 0) else lvl_sess
            merged_sources = list(dict.fromkeys(list(t_sess.get("sources") or []) + list(t_tok.get("sources") or [])))
            if t_level in ("UNTRUSTED_DATA", "INJECTION_DETECTED") and not is_read_only_tool(tool_name):
                srcs = ", ".join(merged_sources) or t_level
                eff_action = "REQUIRE_APPROVAL"
                eff_rule_id = None
                eff_rule_name = f"taint:{t_level}"
                eff_reason = f"LETHAL_TRIFECTA_TAINT_ESCALATION: session tainted ({srcs}) before calling '{tool_name}'."
                if self.metrics:
                    self.metrics.inc_security_block("TAINT_ESCALATION")

        # 8. Synchronous Human-in-the-Loop Hold (Slack / Webhook / Dashboard)
        if eff_action == "REQUIRE_APPROVAL":
            outcome, approval = await self.approvals.request_and_wait(
                tenant=tenant,
                server=server,
                proxy_token_id=token_id,
                tool_name=tool_name,
                arguments_redacted=redact_sensitive_data(arguments),
                args_sha256=args_sha256,
                rule_id=eff_rule_id,
                rule_name=eff_rule_name,
                timeout_seconds=eff_timeout,
                dashboard_url=dashboard_url,
            )
            meta["approval_id"] = str(approval.get("id") or "")
            if outcome == "CONSUMED":
                meta["decision"] = "ALLOW_APPROVED"
                meta["reason"] = f"Approved by {approval.get('decided_by') or 'human'} ({eff_rule_name})"
                if self._is_killed(tenant, server):
                    for prev_id in meta["budget_reservation_ids"]:
                        self.db.release_budget_reservation(tenant_id, prev_id)
                    meta["budget_reservation_ids"].clear()
                    elapsed = (time.perf_counter() - t0) * 1000.0
                    reason = "KILL_SWITCH_ACTIVE: Engaged before upstream execution."
                    if self.metrics:
                        self.metrics.inc_security_block("KILL_SWITCH")
                        self.metrics.inc_mcp_request("DENY", method)
                    self.db.append_audit_log(
                        vault=self.vault,
                        tenant_id=tenant_id,
                        server_id=server_id,
                        proxy_token_id=token_id,
                        mcp_method=method,
                        tool_name=tool_name,
                        args_sha256=args_sha256,
                        decision="DENY",
                        reason=reason,
                        approval_id=meta["approval_id"],
                        latency_ms=elapsed,
                    )
                    return _jsonrpc_error(rpc_id, ERR_KILL_SWITCH_ACTIVE, reason), meta
                return None, meta

            for prev_id in meta["budget_reservation_ids"]:
                self.db.release_budget_reservation(tenant_id, prev_id)
            meta["budget_reservation_ids"].clear()
            elapsed = (time.perf_counter() - t0) * 1000.0
            if outcome == "EXPIRED":
                err_code = ERR_APPROVAL_TIMED_OUT
                msg_text = f"APPROVAL_TIMED_OUT: Request '{meta['approval_id']}' expired and was burned."
                audit_dec = "EXPIRED"
            elif outcome == "KILLED":
                err_code = ERR_KILL_SWITCH_ACTIVE
                msg_text = f"KILL_SWITCH_ACTIVE: Request '{meta['approval_id']}' aborted by kill switch."
                audit_dec = "KILLED"
            else:
                err_code = ERR_APPROVAL_DENIED
                msg_text = f"APPROVAL_DENIED: Request '{meta['approval_id']}' denied by {approval.get('decided_by') or 'human'}."
                audit_dec = "DENY"

            if self.metrics:
                self.metrics.inc_mcp_request(audit_dec, method)
            self.db.append_audit_log(
                vault=self.vault,
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                mcp_method=method,
                tool_name=tool_name,
                args_sha256=args_sha256,
                decision=audit_dec,
                reason=msg_text,
                approval_id=meta["approval_id"],
                latency_ms=elapsed,
            )
            return (
                _jsonrpc_error(
                    rpc_id,
                    err_code,
                    msg_text,
                    data={"approval_id": meta["approval_id"], "status": outcome},
                ),
                meta,
            )

        meta["decision"] = "ALLOW"
        meta["reason"] = eff_reason
        return None, meta

    def _remember_tool(self, token_id: str, rpc_id: Any, tool_name: str) -> None:
        self._recent_tools[(token_id, json.dumps(rpc_id))] = tool_name
        while len(self._recent_tools) > 10000:
            self._recent_tools.popitem(last=False)

    def _inspect_upstream_message(self, ctx: "_UpstreamContext", msg: Any) -> Tuple[Any, List[str], List[str]]:
        """
        Every JSON-RPC message from an upstream server goes through here, whichever transport carried it
        (JSON body, SSE reply, GET stream, legacy SSE). What a message *is* is decided by its shape, not by
        the request it claims to answer. Returns `(clean_message, secret_kinds, injection_findings)`.
        """
        if isinstance(msg, list):
            parts = [self._inspect_upstream_message(ctx, m) for m in msg]
            return (
                [p[0] for p in parts],
                sorted({k for p in parts for k in p[1]}),
                sorted({k for p in parts for k in p[2]}),
            )
        server, token_id = ctx.server, str(ctx.token_row["id"])
        tenant_id = str(ctx.tenant["id"])
        result = msg.get("result") if isinstance(msg, dict) else None
        id_key = json.dumps(msg.get("id")) if isinstance(msg, dict) else ""
        tool_name = ctx.tools_by_id.get(id_key) or (
            self._recent_tools.get((token_id, id_key), "") if ctx.is_shared_stream else ""
        )
        is_tool_list = isinstance(result, dict) and isinstance(result.get("tools"), list)
        if is_tool_list:
            msg = self._process_tools_list_result(
                tenant_id=tenant_id, server=server, token_row=ctx.token_row, rules=ctx.rules, rpc_resp=msg
            )

        dlp_kinds: List[str] = []
        inj_findings: List[str] = []
        if bool(server.get("dlp_redact_responses", 1)):
            msg, dlp_kinds = scrub_secrets_from_mcp_response(msg)
            if self.metrics:
                for k in dlp_kinds:
                    self.metrics.inc_dlp_redaction(k)

        carries_content = (
            not isinstance(msg, dict)
            or bool(tool_name)
            or "method" in msg
            or "error" in msg
            or (isinstance(result, dict) and any(k in result for k in ("content", "contents", "structuredContent")))
        )
        if bool(server.get("taint_tracking_enabled", 1)) and carries_content and not is_tool_list:
            msg, inj_findings = scan_response_for_indirect_injection(msg)
            if inj_findings:
                if self.metrics:
                    self.metrics.inc_security_block("INDIRECT_INJECTION")
                # Recorded against the token as well, so changing Mcp-Session-Id does not clear it.
                for key in (ctx.session_key, f"token:{token_id}"):
                    self.db.set_session_taint(
                        tenant_id=tenant_id,
                        session_key=key,
                        taint_level="INJECTION_DETECTED",
                        source=f"{tool_name or 'upstream'}:{','.join(inj_findings)}",
                    )
            elif tool_name and is_untrusted_reader_tool(tool_name):
                self.db.set_session_taint(
                    tenant_id=tenant_id,
                    session_key=ctx.session_key,
                    taint_level="UNTRUSTED_DATA",
                    source=f"untrusted_reader:{tool_name}",
                )
        return msg, dlp_kinds, inj_findings

    async def _relay_sse(
        self,
        ctx: "_UpstreamContext",
        up_resp: httpx.Response,
        close: Callable[[], Awaitable[None]],
        endpoint_path: Optional[str] = None,
    ) -> AsyncIterator[bytes]:
        """Relays an upstream SSE stream one whole event at a time, inspecting each message."""
        next_kill_check = 0.0
        try:
            async for ev in iter_sse_events(up_resp.aiter_bytes(), MAX_UPSTREAM_BYTES):
                if time.monotonic() >= next_kill_check:
                    next_kill_check = time.monotonic() + 1.0
                    if self._is_killed(ctx.tenant, ctx.server):
                        yield encode_message(
                            json.dumps(_jsonrpc_error(ctx.error_id, ERR_KILL_SWITCH_ACTIVE, "KILL_SWITCH_ACTIVE: Stream closed."))
                        )
                        return
                if endpoint_path and ev.event == "endpoint":
                    query = urlparse(ev.data.strip()).query
                    yield ev.encode(f"{endpoint_path}?{query}" if query else endpoint_path)
                    continue
                if not ev.data_lines:
                    yield ev.encode()
                    continue
                try:
                    msg: Any = json.loads(ev.data)
                except ValueError:
                    msg = None
                clean, dlp_kinds, inj_findings = self._inspect_upstream_message(ctx, ev.data if msg is None else msg)
                if dlp_kinds or inj_findings:
                    self.db.append_audit_log(
                        vault=self.vault,
                        tenant_id=str(ctx.tenant["id"]),
                        server_id=str(ctx.server["id"]),
                        proxy_token_id=str(ctx.token_row["id"]),
                        mcp_method="sse/response",
                        decision="ALLOW_SANITIZED",
                        reason=f"DLP_REDACTED={','.join(dlp_kinds) or 'none'} | TAINT_INJECTION={','.join(inj_findings) or 'none'}",
                    )
                yield ev.encode(str(clean) if msg is None else json.dumps(clean, ensure_ascii=False))
        except (httpx.HTTPError, SseEventTooLarge) as exc:
            yield encode_message(
                json.dumps(_jsonrpc_error(ctx.error_id, ERR_UPSTREAM_ERROR, f"Upstream MCP stream failed: {exc}"))
            )
        finally:
            await close()

    def _record_budget_entries(
        self, tenant_id: str, server_id: str, token_id: str, meta: Dict[str, Any]
    ) -> None:
        if meta.get("method") != "tools/call":
            return
        for arg_path, amount in meta.get("budget_entries") or []:
            self.db.record_budget_usage(
                tenant_id=tenant_id,
                server_id=server_id,
                proxy_token_id=token_id,
                tool_name=str(meta.get("tool_name") or ""),
                arg_path=str(arg_path),
                amount=float(amount),
            )

    async def handle_streamable_post(
        self,
        *,
        request: Request,
        tenant_slug: str,
        server_slug: str,
        upstream_url_override: Optional[str] = None,
    ) -> Response:
        """
        Runs the call in a task so that:
        - a hold longer than `hold_stream_after_seconds` switches to an SSE reply with a comment line every
          `keepalive_seconds` (if the client accepts SSE). Fly closes connections idle for about 60s and
          Cloudflare gives up after about 120s without a reply, which is shorter than a 180s approval.
        - a client that hangs up while waiting cancels the approval, so it cannot be approved afterwards.
        """
        await request.body()
        state: Dict[str, Any] = {"forwarding": False, "close": None}
        task = asyncio.create_task(
            self._handle_post(
                request=request,
                tenant_slug=tenant_slug,
                server_slug=server_slug,
                upstream_url_override=upstream_url_override,
                state=state,
            )
        )
        accepts_sse = "text/event-stream" in (request.headers.get("accept") or "").lower()
        stream_at = time.monotonic() + self.hold_stream_after_seconds
        try:
            while not task.done():
                await asyncio.wait({task}, timeout=min(1.0, self.hold_stream_after_seconds))
                if task.done():
                    break
                if await request.is_disconnected():
                    self._abandon(task, state)
                    return Response(status_code=499)
                if accepts_sse and time.monotonic() >= stream_at:
                    return StreamingResponse(
                        self._held_stream(task, state),
                        media_type="text/event-stream",
                        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
                    )
        except asyncio.CancelledError:
            self._abandon(task, state)
            raise
        return task.result()

    def _abandon(self, task: "asyncio.Task[Response]", state: Dict[str, Any]) -> None:
        """The client is gone. Stops the call if it has not been sent upstream; otherwise lets it finish so it is audited."""
        if not state["forwarding"]:
            task.cancel()
        self._abandoned.add(task)

        def _done(t: "asyncio.Task[Response]") -> None:
            self._abandoned.discard(t)
            if not t.cancelled() and t.exception() is None and state["close"] is not None:
                asyncio.ensure_future(state["close"]())

        task.add_done_callback(_done)

    async def _held_stream(self, task: "asyncio.Task[Response]", state: Dict[str, Any]) -> AsyncIterator[bytes]:
        handed_over = False
        try:
            while not task.done():
                yield b": f44 waiting\n\n"
                await asyncio.wait({task}, timeout=self.keepalive_seconds)
            handed_over = True
            try:
                resp = task.result()
            except HTTPException as exc:
                yield encode_message(json.dumps(_jsonrpc_error(None, ERR_UPSTREAM_ERROR, str(exc.detail))))
                return
            if isinstance(resp, StreamingResponse):
                async for chunk in resp.body_iterator:
                    yield chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8")
            elif resp.body:
                yield encode_message(bytes(resp.body).decode("utf-8"))
        finally:
            if not handed_over:
                self._abandon(task, state)

    async def _read_capped(self, up_resp: httpx.Response) -> bytes:
        buf = bytearray()
        async for chunk in up_resp.aiter_bytes():
            buf += chunk
            if len(buf) > MAX_UPSTREAM_BYTES:
                raise httpx.DecodingError(f"response exceeded {MAX_UPSTREAM_BYTES} bytes")
        return bytes(buf)

    def _audit_forwarded(
        self, ctx: "_UpstreamContext", m: Dict[str, Any], *, decision: str = "", extra: str = ""
    ) -> None:
        if self.metrics:
            self.metrics.inc_mcp_request(decision or m["decision"], m["method"])
        self.db.append_audit_log(
            vault=self.vault,
            tenant_id=str(ctx.tenant["id"]),
            server_id=str(ctx.server["id"]),
            proxy_token_id=str(ctx.token_row["id"]),
            mcp_method=m["method"],
            tool_name=m["tool_name"],
            args_sha256=m["args_sha256"],
            decision=decision or m["decision"],
            reason=m["reason"] + extra,
            approval_id=m["approval_id"],
            latency_ms=(time.perf_counter() - m["started_at"]) * 1000.0,
        )

    async def _handle_post(
        self,
        *,
        request: Request,
        tenant_slug: str,
        server_slug: str,
        upstream_url_override: Optional[str],
        state: Dict[str, Any],
    ) -> Response:
        tenant, server, token_row = self._authenticate(
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            authorization=request.headers.get("authorization"),
        )
        tenant_id, server_id, token_id = str(tenant["id"]), str(server["id"]), str(token_row["id"])
        raw_body = await request.body()
        if not raw_body:
            return JSONResponse(
                status_code=400,
                content=_jsonrpc_error(None, -32700, "Parse error: empty request body."),
            )
        try:
            body_obj = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return JSONResponse(
                status_code=400,
                content=_jsonrpc_error(None, -32700, "Parse error: invalid JSON."),
            )

        is_batch = isinstance(body_obj, list)
        messages: List[Any] = body_obj if is_batch else [body_obj]
        if not messages:
            return JSONResponse(status_code=400, content=_jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
        error_id = None if is_batch or not isinstance(body_obj, dict) else body_obj.get("id")

        mismatch = _header_mismatch(request, body_obj)
        if mismatch:
            return JSONResponse(status_code=400, content=_jsonrpc_error(error_id, ERR_HEADER_MISMATCH, mismatch))

        target_url = upstream_url_override or str(server["upstream_url"])
        try:
            safe_url = self._validate_upstream(target_url)
        except SsrfBlockedError as exc:
            return JSONResponse(
                status_code=403,
                content=_jsonrpc_error(error_id, ERR_POLICY_DENIED, str(exc)),
            )

        session_key = request.headers.get("mcp-session-id") or token_id
        idem_key = request.headers.get("x-idempotency-key")
        dashboard_url = public_base_url(request)

        blocked_responses: Dict[int, Dict[str, Any]] = {}
        allowed_indices: List[int] = []
        metas: Dict[int, Dict[str, Any]] = {}
        for idx, item in enumerate(messages):
            if not isinstance(item, dict):
                blocked_responses[idx] = _jsonrpc_error(None, -32600, "Invalid JSON-RPC request object.")
                continue
            err_resp, meta = await self._gate_single_message(
                msg=item,
                tenant=tenant,
                server=server,
                token_row=token_row,
                session_key=session_key,
                idempotency_key=idem_key if not is_batch else None,
                dashboard_url=dashboard_url,
            )
            metas[idx] = meta
            if err_resp is not None:
                blocked_responses[idx] = err_resp
            else:
                allowed_indices.append(idx)

        if not allowed_indices:
            if is_batch:
                return JSONResponse(
                    status_code=200,
                    content=[blocked_responses[i] for i in range(len(messages))],
                )
            return JSONResponse(status_code=200, content=blocked_responses[0])

        forward_payload: Any = (
            [messages[i] for i in allowed_indices] if is_batch else messages[allowed_indices[0]]
        )
        ctx = _UpstreamContext(
            tenant=tenant,
            server=server,
            token_row=token_row,
            session_key=session_key,
            rules=self.db.list_policy_rules(tenant_id, server_id=server_id),
            error_id=error_id,
        )
        for idx in allowed_indices:
            if metas[idx]["method"] == "tools/call" and "id" in messages[idx]:
                ctx.tools_by_id[json.dumps(messages[idx]["id"])] = metas[idx]["tool_name"]
                self._remember_tool(token_id, messages[idx]["id"], metas[idx]["tool_name"])

        client, owns_client = self._get_client(timeout_s=60.0)
        upstream_resp: Optional[httpx.Response] = None

        async def _close() -> None:
            if upstream_resp is not None:
                await upstream_resp.aclose()
            if owns_client:
                await client.aclose()

        try:
            req = client.build_request(
                "POST",
                safe_url,
                headers=self._build_upstream_headers(request, tenant_id, server),
                content=json.dumps(forward_payload).encode("utf-8"),
            )
            state["forwarding"] = True
            upstream_resp = await client.send(req, stream=True)
            resp_headers: Dict[str, str] = {}
            if upstream_resp.headers.get("mcp-session-id"):
                resp_headers["Mcp-Session-Id"] = upstream_resp.headers["mcp-session-id"]

            if "text/event-stream" in upstream_resp.headers.get("content-type", "").lower():
                for idx in allowed_indices:
                    self._record_budget_entries(tenant_id, server_id, token_id, metas[idx])
                    self._audit_forwarded(ctx, metas[idx])
                state["close"] = _close
                blocked = [encode_message(json.dumps(r)) for r in blocked_responses.values()]
                relay = self._relay_sse(ctx, upstream_resp, _close)

                async def _with_blocked() -> AsyncIterator[bytes]:
                    for chunk in blocked:
                        yield chunk
                    async for chunk in relay:
                        yield chunk

                return StreamingResponse(
                    _with_blocked(),
                    status_code=upstream_resp.status_code,
                    media_type="text/event-stream",
                    headers=resp_headers,
                )

            raw_up = await self._read_capped(upstream_resp)
            await _close()
        except (httpx.HTTPError, SsrfBlockedError) as exc:
            # The request may have reached the server before the failure, so it is still recorded.
            for idx in allowed_indices:
                for prev_id in metas[idx].get("budget_reservation_ids") or []:
                    self.db.release_budget_reservation(tenant_id, prev_id)
                self._audit_forwarded(ctx, metas[idx], decision="UPSTREAM_ERROR", extra=f" | {type(exc).__name__}")
            await _close()
            return JSONResponse(
                status_code=502,
                content=_jsonrpc_error(error_id, ERR_UPSTREAM_ERROR, f"Upstream MCP connection failed: {exc}"),
            )

        for idx in allowed_indices:
            self._record_budget_entries(tenant_id, server_id, token_id, metas[idx])

        if upstream_resp.status_code == 202 or not raw_up.strip():
            for idx in allowed_indices:
                self._audit_forwarded(ctx, metas[idx])
            if not blocked_responses:
                return Response(status_code=202, headers=resp_headers)
            return JSONResponse(content=list(blocked_responses.values()), headers=resp_headers)

        try:
            up_json = json.loads(raw_up.decode("utf-8"))
        except Exception:
            for idx in allowed_indices:
                self._audit_forwarded(ctx, metas[idx], decision="UPSTREAM_ERROR", extra=" | NON_JSON_REPLY")
            return JSONResponse(
                status_code=502,
                content=_jsonrpc_error(
                    error_id,
                    ERR_UPSTREAM_ERROR,
                    f"Upstream MCP server returned non-JSON HTTP {upstream_resp.status_code}.",
                ),
            )

        # Replies are matched to requests by JSON-RPC id: servers may answer a batch in any order,
        # and notifications get no reply at all.
        cleaned: List[Any] = []
        notes: Dict[str, str] = {}
        for item in up_json if isinstance(up_json, list) else [up_json]:
            clean, dlp_kinds, inj_findings = self._inspect_upstream_message(ctx, item)
            cleaned.append(clean)
            note = (f" | DLP_REDACTED={','.join(dlp_kinds)}" if dlp_kinds else "") + (
                f" | TAINT_INJECTION={','.join(inj_findings)}" if inj_findings else ""
            )
            if isinstance(item, dict):
                notes[json.dumps(item.get("id"))] = note
        for idx in allowed_indices:
            self._audit_forwarded(ctx, metas[idx], extra=notes.get(json.dumps(messages[idx].get("id")), ""))

        if not is_batch:
            return JSONResponse(
                status_code=upstream_resp.status_code,
                content=cleaned if isinstance(up_json, list) else cleaned[0],
                headers=resp_headers,
            )
        by_id = {json.dumps(c.get("id")): c for c in cleaned if isinstance(c, dict)}
        merged: List[Any] = []
        for idx in range(len(messages)):
            if idx in blocked_responses:
                merged.append(blocked_responses[idx])
            elif isinstance(messages[idx], dict) and "id" in messages[idx]:
                reply = by_id.pop(json.dumps(messages[idx]["id"]), None)
                if reply is not None:
                    merged.append(reply)
        merged.extend(by_id.values())
        return JSONResponse(status_code=200, content=merged, headers=resp_headers)

    async def _open_stream(
        self, *, request: Request, tenant_slug: str, server_slug: str, endpoint_path: Optional[str], accept: Optional[str]
    ) -> Response:
        """GET streams (server-initiated messages, and every reply on the legacy SSE transport)."""
        tenant, server, token_row = self._authenticate(
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            authorization=request.headers.get("authorization"),
        )
        if self._is_killed(tenant, server):
            return JSONResponse(
                status_code=403,
                content=_jsonrpc_error(None, ERR_KILL_SWITCH_ACTIVE, "KILL_SWITCH_ACTIVE: Emergency kill switch is engaged."),
            )
        try:
            safe_url = self._validate_upstream(str(server["upstream_url"]))
        except SsrfBlockedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        hdrs = self._build_upstream_headers(request, str(tenant["id"]), server)
        if accept:
            hdrs["Accept"] = accept
        ctx = _UpstreamContext(
            tenant=tenant,
            server=server,
            token_row=token_row,
            session_key=request.headers.get("mcp-session-id") or str(token_row["id"]),
            rules=self.db.list_policy_rules(str(tenant["id"]), server_id=str(server["id"])),
            is_shared_stream=True,
        )
        # A quiet stream is normal here, so there is no read timeout.
        client, owns_client = self._get_client(timeout_s=httpx.Timeout(60.0, read=None))
        up_resp: Optional[httpx.Response] = None

        async def _close() -> None:
            if up_resp is not None:
                await up_resp.aclose()
            if owns_client:
                await client.aclose()

        try:
            up_resp = await client.send(client.build_request("GET", safe_url, headers=hdrs), stream=True)
            if "text/event-stream" in up_resp.headers.get("content-type", "").lower():
                return StreamingResponse(
                    self._relay_sse(ctx, up_resp, _close, endpoint_path),
                    status_code=up_resp.status_code,
                    media_type="text/event-stream",
                )
            raw = await self._read_capped(up_resp)
            await _close()
        except (httpx.HTTPError, SsrfBlockedError) as exc:
            await _close()
            return JSONResponse(
                status_code=502, content=_jsonrpc_error(None, ERR_UPSTREAM_ERROR, f"Upstream MCP connection failed: {exc}")
            )
        if not raw.strip():
            return Response(status_code=up_resp.status_code)
        try:
            clean, _, _ = self._inspect_upstream_message(ctx, json.loads(raw.decode("utf-8")))
        except ValueError:
            return JSONResponse(
                status_code=up_resp.status_code if up_resp.status_code >= 400 else 502,
                content=_jsonrpc_error(
                    None, ERR_UPSTREAM_ERROR, f"Upstream MCP server returned non-JSON HTTP {up_resp.status_code}."
                ),
            )
        return JSONResponse(status_code=up_resp.status_code, content=clean)

    async def handle_streamable_passthrough(
        self,
        *,
        request: Request,
        method: str,
        tenant_slug: str,
        server_slug: str,
    ) -> Response:
        if method == "GET":
            return await self._open_stream(
                request=request, tenant_slug=tenant_slug, server_slug=server_slug, endpoint_path=None, accept=None
            )
        # DELETE ends an upstream session. It runs no tools, so it stays available while killed.
        tenant, server, _ = self._authenticate(
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            authorization=request.headers.get("authorization"),
        )
        try:
            safe_url = self._validate_upstream(str(server["upstream_url"]))
        except SsrfBlockedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        client, owns_client = self._get_client(timeout_s=60.0)
        try:
            up_resp = await client.request(
                method, safe_url, headers=self._build_upstream_headers(request, str(tenant["id"]), server)
            )
            return Response(status_code=up_resp.status_code)
        except (httpx.HTTPError, SsrfBlockedError) as exc:
            return JSONResponse(
                status_code=502, content=_jsonrpc_error(None, ERR_UPSTREAM_ERROR, f"Upstream MCP connection failed: {exc}")
            )
        finally:
            if owns_client:
                await client.aclose()

    async def handle_legacy_sse(
        self,
        *,
        request: Request,
        tenant_slug: str,
        server_slug: str,
    ) -> Response:
        return await self._open_stream(
            request=request,
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            endpoint_path=f"/t/{tenant_slug}/s/{server_slug}/messages",
            accept="text/event-stream",
        )

    async def handle_legacy_messages(
        self,
        *,
        request: Request,
        tenant_slug: str,
        server_slug: str,
    ) -> Response:
        tenant, server, _ = self._authenticate(
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            authorization=request.headers.get("authorization"),
        )
        base = str(server["upstream_url"])
        messages_url = urljoin(base if base.endswith("/") else base + "/", "messages")
        if base.rstrip("/").endswith("/sse"):
            messages_url = base.rstrip("/")[:-4] + "/messages"
        if request.url.query:
            messages_url = f"{messages_url}?{request.url.query}"
        return await self.handle_streamable_post(
            request=request,
            tenant_slug=tenant_slug,
            server_slug=server_slug,
            upstream_url_override=messages_url,
        )
