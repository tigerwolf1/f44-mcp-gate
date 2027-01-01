"""
Honest Apache-2.0 Open-Core Plan Catalog.
Zero exaggerated VPC cluster promises or inflated one-time source buyout fees.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional


PLANS: List[Dict[str, Any]] = [
    {
        "id": "open_source",
        "name": "Self-Hosted Open Core",
        "price_monthly_usd": 0,
        "billing_label": "Free forever · Apache-2.0",
        "highlighted": False,
        "summary": "Full source code, inspectable by your security team. Deploy on Docker Compose + PostgreSQL in 60 seconds.",
        "features": [
            "Transparent MCP Streamable HTTP + legacy SSE proxy",
            "Tool-poisoning scanner & rug-pull schema pinning",
            "Response secret DLP scrubbing (AWS, Stripe, GitHub, PEM, DB URLs)",
            "Slack interactive approvals + instant kill switch",
            "Multi-tenant PostgreSQL & RBAC included",
        ],
    },
    {
        "id": "cloud_pro",
        "name": "Managed Cloud Pro",
        "price_monthly_usd": 29,
        "billing_label": "$29 / month (per workspace)",
        "highlighted": True,
        "summary": "We host, patch, and back up your F-44 proxy so your team skips running Postgres and TLS.",
        "features": [
            "Up to 10 upstream MCP servers",
            "Unlimited Slack & signed webhook approvals",
            "30-day tamper-evident audit chain retention",
            "CSV & JSON audit exports",
            "Email support",
        ],
    },
    {
        "id": "cloud_team",
        "name": "Managed Cloud Team",
        "price_monthly_usd": 99,
        "billing_label": "$99 / month (per workspace)",
        "highlighted": False,
        "summary": "For engineering teams running production AI agents across multiple environments and approvers.",
        "features": [
            "Unlimited upstream MCP servers & scoped tokens",
            "Multi-user RBAC (Owner, Admin, Approver, Viewer)",
            "90-day tamper-evident audit retention",
            "Priority support & onboarding help",
            "Dedicated Slack escalation alerts",
        ],
    },
    {
        "id": "enterprise",
        "name": "Design Partners / Custom",
        "price_monthly_usd": None,
        "billing_label": "Custom",
        "highlighted": False,
        "summary": "For regulated teams needing custom SSO, longer retention, or hands-on architecture support.",
        "features": [
            "Custom audit retention & SIEM streaming",
            "Private deployment guidance & custom policies",
            "Direct engineering channel",
            "Honest scope — only pay for what is actually built",
        ],
    },
]


def get_plans() -> List[Dict[str, Any]]:
    return [dict(p) for p in PLANS]


def max_servers_for_plan(plan_tier: str) -> Optional[int]:
    """
    MCP servers a workspace may register, or None for no limit. Limits only apply on an instance that
    sells plans (STRIPE_SECRET_KEY set), so self-hosting is never limited.
    Pro is 10, as advertised. The free limit is off until F44_FREE_MAX_SERVERS is set.
    """
    if not os.environ.get("STRIPE_SECRET_KEY", "").strip():
        return None
    if plan_tier == "cloud_pro":
        return 10
    if plan_tier == "cloud_free":
        raw = os.environ.get("F44_FREE_MAX_SERVERS", "").strip()
        return int(raw) if raw else None
    return None
