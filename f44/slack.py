"""
Slack Block Kit Approvals, HMAC-SHA256 Signature Verification & Signed Outbound Webhooks.

Implements:
- Exact Slack `v0` request signature verification (`X-Slack-Signature` + `X-Slack-Request-Timestamp`)
  with constant-time comparison and 300-second replay protection.
- Rich Block Kit messages with real interactive buttons:
    - `Approve Once` (`action_id="f44_approve"`)
    - `Deny` (`action_id="f44_deny"`)
    - `Deny & Kill Switch` (`action_id="f44_deny_kill"`)
- In-place `chat.update` replacement after decision or timeout so stale buttons never linger.
- Signed generic webhooks (`X-F44-Signature: t=<ts>,v1=<hmac_sha256>`) with SSRF protection.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List, Optional

import httpx

from .crypto import SecretVault, canonical_json_bytes, sign_outbound_webhook
from .db import Database
from .security import PinnedIPTransport, SsrfBlockedError, assert_safe_upstream_url

logger = logging.getLogger("f44.slack")


def verify_slack_signature(
    *,
    signing_secret: str,
    timestamp_header: Optional[str],
    signature_header: Optional[str],
    raw_body: bytes,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
) -> bool:
    """
    Verifies Slack's `v0=HMAC-SHA256(signing_secret, f"v0:{timestamp}:{raw_body}")` signature
    in constant time with replay-window enforcement.
    """
    if not signing_secret or not timestamp_header or not signature_header:
        return False
    try:
        ts = int(str(timestamp_header).strip())
    except ValueError:
        return False
    current = now if now is not None else time.time()
    if abs(current - ts) > tolerance_seconds:
        return False
    basestring = f"v0:{ts}:".encode("utf-8") + raw_body
    expected = (
        "v0="
        + hmac.new(
            signing_secret.encode("utf-8"), basestring, hashlib.sha256
        ).hexdigest()
    )
    return hmac.compare_digest(expected, str(signature_header).strip())


def _mrkdwn(text: Any) -> str:
    """
    Escapes text that an agent or MCP server controls, so it cannot close the code block and add its
    own formatting, links or mentions to the message a human approves from.
    """
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "\u02cb")


def build_approval_slack_blocks(
    *,
    approval: Dict[str, Any],
    tenant_name: str,
    server_slug: str,
    dashboard_url: str = "",
    interactive: bool = True,
) -> List[Dict[str, Any]]:
    approval_id = str(approval["id"])
    tool_name = str(approval["tool_name"])
    rule_name = str(approval.get("rule_name") or "policy_rule")
    args_sha = str(approval.get("args_sha256") or "")[:16]
    expires_ts = int(float(approval.get("expires_at") or time.time()))
    expires_utc = datetime.fromtimestamp(expires_ts, tz=timezone.utc).strftime(
        "%H:%M:%S UTC"
    )
    args_preview = json.dumps(approval.get("arguments_redacted") or {}, indent=2)
    if len(args_preview) > 1200:
        args_preview = args_preview[:1200] + "\n... (truncated)"

    blocks: List[Dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"Approval Required: {tool_name}"[:150],
                "emoji": True,
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Workspace:*\n{_mrkdwn(tenant_name)}"},
                {"type": "mrkdwn", "text": f"*MCP Server:*\n`{server_slug}`"},
                {"type": "mrkdwn", "text": f"*Matched Rule:*\n{_mrkdwn(rule_name)}"},
                {"type": "mrkdwn", "text": f"*Expires:*\n{expires_utc}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Redacted Arguments* (`args_sha256: {args_sha}…`)\n```{_mrkdwn(args_preview)}```",
            },
        },
        {
            "type": "actions",
            "block_id": f"f44_approval_{approval_id}",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Approve Once"},
                    "style": "primary",
                    "action_id": "f44_approve",
                    "value": approval_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "style": "danger",
                    "action_id": "f44_deny",
                    "value": approval_id,
                },
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Deny & Kill Switch"},
                    "style": "danger",
                    "action_id": "f44_deny_kill",
                    "value": approval_id,
                },
            ],
        },
    ]
    if not interactive:
        # Without the app's signing secret a button click cannot be verified, so do not show buttons.
        blocks = [b for b in blocks if b["type"] != "actions"]
    if dashboard_url:
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"ID `{approval_id}` · <{dashboard_url}/app|Open F-44 Dashboard>",
                    }
                ],
            }
        )
    return blocks


def build_resolved_slack_blocks(
    *,
    approval: Dict[str, Any],
    resolution_label: str,
    actor: str,
) -> List[Dict[str, Any]]:
    approval_id = str(approval["id"])
    tool_name = str(approval["tool_name"])
    args_sha = str(approval.get("args_sha256") or "")[:16]
    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{resolution_label}: {tool_name}"[:150],
                "emoji": True,
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"*Decision:* {resolution_label}\n"
                    f"*Decided By:* `{_mrkdwn(actor)}`\n"
                    f"*Approval ID:* `{approval_id}` (`args_sha256: {args_sha}…`)"
                ),
            },
        },
    ]


async def dispatch_approval_notifications(
    *,
    db: Database,
    vault: SecretVault,
    approval: Dict[str, Any],
    tenant: Dict[str, Any],
    server: Dict[str, Any],
    dashboard_url: str = "",
    http_client: Optional[httpx.AsyncClient] = None,
) -> List[Dict[str, Any]]:
    """Dispatches an approval hold notification to all enabled tenant channels."""
    tenant_id = str(tenant["id"])
    channels = db.list_notification_channels(tenant_id, enabled_only=True)
    if not channels:
        return []

    blocks = build_approval_slack_blocks(
        approval=approval,
        tenant_name=str(tenant["name"]),
        server_slug=str(server["slug"]),
        dashboard_url=dashboard_url,
    )
    fallback_text = (
        f"F-44 Approval Required: {approval['tool_name']} on {server['slug']} ({approval['id']})"
    )

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(transport=PinnedIPTransport(), timeout=8.0, follow_redirects=False)
    results: List[Dict[str, Any]] = []
    try:
        for ch in channels:
            try:
                cfg = vault.decrypt_json(str(ch["encrypted_config"]), aad=tenant_id)
                ctype = str(ch["channel_type"])

                if ctype == "slack_bot":
                    bot_token = str(cfg.get("bot_token") or "")
                    slack_channel = str(cfg.get("channel_id") or "")
                    if not bot_token or not slack_channel:
                        continue
                    resp = await client.post(
                        "https://slack.com/api/chat.postMessage",
                        headers={"Authorization": f"Bearer {bot_token}"},
                        json={
                            "channel": slack_channel,
                            "text": fallback_text,
                            "blocks": blocks,
                        },
                    )
                    data = resp.json() if resp.content else {}
                    if data.get("ok") and data.get("ts"):
                        db.set_approval_slack_message(
                            tenant_id,
                            str(approval["id"]),
                            str(data.get("channel") or slack_channel),
                            str(data["ts"]),
                        )
                    results.append({"channel_id": ch["id"], "type": ctype, "ok": bool(data.get("ok"))})

                elif ctype == "slack_webhook":
                    webhook_url = str(cfg.get("webhook_url") or "")
                    if not webhook_url:
                        continue
                    safe_url, _, _ = assert_safe_upstream_url(webhook_url, check_dns=True)
                    resp = await client.post(
                        safe_url,
                        json={
                            "text": fallback_text,
                            "blocks": build_approval_slack_blocks(
                                approval=approval,
                                tenant_name=str(tenant["name"]),
                                server_slug=str(server["slug"]),
                                dashboard_url=dashboard_url,
                                interactive=bool(cfg.get("signing_secret")),
                            ),
                        },
                    )
                    results.append(
                        {"channel_id": ch["id"], "type": ctype, "ok": 200 <= resp.status_code < 300}
                    )

                elif ctype == "webhook":
                    webhook_url = str(cfg.get("url") or "")
                    signing_secret = str(cfg.get("signing_secret") or "")
                    if not webhook_url:
                        continue
                    safe_url, _, _ = assert_safe_upstream_url(webhook_url, check_dns=True)
                    payload_obj = {
                        "event": "f44.approval.requested",
                        "approval_id": approval["id"],
                        "tenant_id": tenant_id,
                        "server_slug": server["slug"],
                        "tool_name": approval["tool_name"],
                        "args_sha256": approval["args_sha256"],
                        "arguments_redacted": approval.get("arguments_redacted") or {},
                        "rule_name": approval.get("rule_name") or "",
                        "expires_at": approval["expires_at"],
                        "approve_url": f"{dashboard_url}/api/v1/approvals/{approval['id']}/decide"
                        if dashboard_url
                        else f"/api/v1/approvals/{approval['id']}/decide",
                    }
                    raw_body = canonical_json_bytes(payload_obj)
                    hdrs = {"Content-Type": "application/json"}
                    if signing_secret:
                        hdrs["X-F44-Signature"] = sign_outbound_webhook(
                            signing_secret, int(time.time()), raw_body
                        )
                    resp = await client.post(safe_url, content=raw_body, headers=hdrs)
                    results.append(
                        {"channel_id": ch["id"], "type": ctype, "ok": 200 <= resp.status_code < 300}
                    )
            except (SsrfBlockedError, Exception) as exc:
                logger.warning("Notification dispatch failed for channel %s: %s", ch.get("id"), exc)
                results.append({"channel_id": ch.get("id"), "ok": False, "error": str(exc)})
    finally:
        if owns_client:
            await client.aclose()
    return results


async def update_slack_approval_message(
    *,
    db: Database,
    vault: SecretVault,
    approval: Dict[str, Any],
    resolution_label: str,
    actor: str,
    http_client: Optional[httpx.AsyncClient] = None,
) -> bool:
    """Replaces the interactive Slack buttons in-place once an approval is decided or expired."""
    slack_channel = str(approval.get("slack_channel") or "")
    slack_ts = str(approval.get("slack_ts") or "")
    if not slack_channel or not slack_ts:
        return False

    tenant_id = str(approval["tenant_id"])
    channels = db.list_notification_channels(tenant_id, enabled_only=True)
    bot_token = ""
    for ch in channels:
        if ch["channel_type"] == "slack_bot":
            cfg = vault.decrypt_json(str(ch["encrypted_config"]), aad=tenant_id)
            if cfg.get("bot_token"):
                bot_token = str(cfg["bot_token"])
                break
    if not bot_token:
        return False

    blocks = build_resolved_slack_blocks(
        approval=approval, resolution_label=resolution_label, actor=actor
    )
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=8.0, follow_redirects=False)
    try:
        resp = await client.post(
            "https://slack.com/api/chat.update",
            headers={"Authorization": f"Bearer {bot_token}"},
            json={
                "channel": slack_channel,
                "ts": slack_ts,
                "text": f"{resolution_label}: {approval['tool_name']} by {actor}",
                "blocks": blocks,
            },
        )
        data = resp.json() if resp.content else {}
        return bool(data.get("ok"))
    except Exception as exc:
        logger.warning("Failed to update Slack message %s: %s", slack_ts, exc)
        return False
    finally:
        if owns_client:
            await client.aclose()
