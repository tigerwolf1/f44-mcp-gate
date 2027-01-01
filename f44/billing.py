"""
Stripe Billing Integration for F-44 MCP Gate v3.1.

Uses `httpx` (already a core dependency) and Python stdlib HMAC-SHA256 for
webhook signature verification — zero extra SDK bloat.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import logging
import os
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx


logger = logging.getLogger(__name__)

STRIPE_API_BASE = "https://api.stripe.com/v1"


class StripeApiError(RuntimeError):
    """Raised when the Stripe REST API returns a non-2xx response or network error."""

    def __init__(self, status_code: int, message: str, code: str = "", param: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code
        self.param = param

    @property
    def customer_missing(self) -> bool:
        """
        The saved customer does not exist for the current key. Happens after switching from a test key
        to a live key, or to another Stripe account.
        """
        return self.code == "resource_missing" and self.param == "customer"


@dataclass(frozen=True)
class StripeBillingConfig:
    secret_key: str
    webhook_secret: str
    price_pro_monthly: str
    price_team_monthly: str

    @classmethod
    def from_env(cls) -> "StripeBillingConfig":
        return cls(
            secret_key=os.environ.get("STRIPE_SECRET_KEY", "").strip(),
            webhook_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip(),
            price_pro_monthly=os.environ.get("STRIPE_PRICE_PRO_MONTHLY", "").strip(),
            price_team_monthly=os.environ.get("STRIPE_PRICE_TEAM_MONTHLY", "").strip(),
        )

    @property
    def checkout_configured(self) -> bool:
        return bool(self.secret_key and (self.price_pro_monthly or self.price_team_monthly))

    @property
    def webhook_configured(self) -> bool:
        return bool(self.webhook_secret)

    def mode(self) -> str:
        if not self.secret_key:
            return "unconfigured"
        if self.secret_key.startswith("sk_live_") or self.secret_key.startswith("rk_live_"):
            return "live"
        if self.secret_key.startswith("sk_test_") or self.secret_key.startswith("rk_test_"):
            return "test"
        return "configured"

    def price_id_for_tier(self, plan_tier: str) -> str:
        if plan_tier == "cloud_pro":
            return self.price_pro_monthly
        if plan_tier == "cloud_team":
            return self.price_team_monthly
        return ""

    def missing_env(self) -> list[str]:
        missing: list[str] = []
        if not self.secret_key:
            missing.append("STRIPE_SECRET_KEY")
        if not self.webhook_secret:
            missing.append("STRIPE_WEBHOOK_SECRET")
        if not self.price_pro_monthly:
            missing.append("STRIPE_PRICE_PRO_MONTHLY")
        if not self.price_team_monthly:
            missing.append("STRIPE_PRICE_TEAM_MONTHLY")
        return missing


def billing_mode(cfg: Optional[StripeBillingConfig] = None) -> str:
    return (cfg or StripeBillingConfig.from_env()).mode()


def plan_tier_for_price_id(price_id: str, cfg: StripeBillingConfig) -> Optional[str]:
    pid = (price_id or "").strip()
    if not pid:
        return None
    if cfg.price_pro_monthly and hmac.compare_digest(pid, cfg.price_pro_monthly):
        return "cloud_pro"
    if cfg.price_team_monthly and hmac.compare_digest(pid, cfg.price_team_monthly):
        return "cloud_team"
    return None


def verify_stripe_signature(
    *,
    raw_body: bytes,
    sig_header: Optional[str],
    webhook_secret: str,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> bool:
    """
    Verifies Stripe's `Stripe-Signature` header (`t=<unix>,v1=<hex>[,v1=<hex>...]`)
    using constant-time HMAC-SHA256 comparison and replay tolerance window.
    """
    if not webhook_secret or not sig_header:
        return False

    timestamp_str = ""
    signatures: list[str] = []
    for part in sig_header.split(","):
        kv = part.strip().split("=", 1)
        if len(kv) != 2:
            continue
        key, val = kv[0].strip(), kv[1].strip()
        if key == "t":
            timestamp_str = val
        elif key == "v1" and val:
            signatures.append(val)

    if not timestamp_str or not signatures:
        return False
    try:
        ts_val = int(timestamp_str)
    except ValueError:
        return False

    current_ts = int(now_ts if now_ts is not None else time.time())
    if abs(current_ts - ts_val) > tolerance_seconds:
        return False

    signed_payload = f"{timestamp_str}.".encode("utf-8") + raw_body
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    return any(hmac.compare_digest(expected, sig) for sig in signatures)


class StripeClient:
    """Minimal async Stripe REST API client backed by httpx."""

    def __init__(
        self,
        cfg: StripeBillingConfig,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        timeout_seconds: float = 15.0,
    ):
        self.cfg = cfg
        self._transport = transport
        self._timeout = timeout_seconds

    async def _post(self, path: str, form_data: Dict[str, str]) -> Dict[str, Any]:
        return await self._request("POST", path, form_data)

    async def _request(self, method: str, path: str, form_data: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not self.cfg.secret_key:
            raise StripeApiError(503, "STRIPE_NOT_CONFIGURED: STRIPE_SECRET_KEY is not set.")
        headers = {"Authorization": f"Bearer {self.cfg.secret_key}"}
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout,
            ) as client:
                resp = await client.request(
                    method,
                    f"{STRIPE_API_BASE}{path}",
                    headers=headers,
                    data=form_data,
                )
        except httpx.HTTPError as exc:
            raise StripeApiError(502, f"STRIPE_NETWORK_ERROR: {exc}") from exc

        try:
            payload = resp.json()
        except ValueError:
            payload = {}

        if resp.status_code >= 400:
            err = payload.get("error") if isinstance(payload.get("error"), dict) else {}
            raise StripeApiError(
                resp.status_code,
                f"STRIPE_API_ERROR ({resp.status_code}): {err.get('message') or resp.text[:240]}",
                code=str(err.get("code") or ""),
                param=str(err.get("param") or ""),
            )
        return payload

    async def subscription_is_running(self, subscription_id: str, saved_status: str) -> bool:
        """
        Asks Stripe whether a saved subscription still bills the customer. A restricted key without
        "Subscriptions: Read" cannot ask, so the status last reported by Stripe's webhook is used.
        """
        try:
            sub = await self._request("GET", f"/subscriptions/{quote(subscription_id, safe='')}")
        except StripeApiError as exc:
            if exc.status_code == 404:
                return False
            if exc.status_code != 403:
                raise
            logger.warning("Stripe key cannot read subscriptions; using the saved status '%s'. %s", saved_status, exc.message)
            return saved_status not in ("", "none", "canceled", "incomplete_expired")
        return str(sub.get("status") or "") not in ("canceled", "incomplete_expired")

    async def ensure_customer(
        self,
        *,
        tenant_id: str,
        tenant_slug: str,
        email: str,
        existing_customer_id: Optional[str] = None,
    ) -> str:
        if existing_customer_id:
            return existing_customer_id
        data = await self._post(
            "/customers",
            {
                "email": email,
                "name": tenant_slug,
                "metadata[tenant_id]": tenant_id,
                "metadata[tenant_slug]": tenant_slug,
                "metadata[app]": "f44-mcp-gate",
            },
        )
        cid = str(data.get("id") or "")
        if not cid:
            raise StripeApiError(502, "STRIPE_API_ERROR: Customer response missing id.")
        return cid

    async def create_checkout_session(
        self,
        *,
        customer_id: str,
        price_id: str,
        tenant_id: str,
        plan_tier: str,
        success_url: str,
        cancel_url: str,
    ) -> Dict[str, Any]:
        data = await self._post(
            "/checkout/sessions",
            {
                "mode": "subscription",
                "customer": customer_id,
                "client_reference_id": tenant_id,
                "line_items[0][price]": price_id,
                "line_items[0][quantity]": "1",
                "success_url": success_url,
                "cancel_url": cancel_url,
                "allow_promotion_codes": "true",
                "metadata[tenant_id]": tenant_id,
                "metadata[plan_tier]": plan_tier,
                "subscription_data[metadata][tenant_id]": tenant_id,
                "subscription_data[metadata][plan_tier]": plan_tier,
            },
        )
        return {
            "session_id": str(data.get("id") or ""),
            "url": str(data.get("url") or ""),
        }

    async def create_portal_session(
        self,
        *,
        customer_id: str,
        return_url: str,
    ) -> Dict[str, Any]:
        data = await self._post(
            "/billing_portal/sessions",
            {
                "customer": customer_id,
                "return_url": return_url,
            },
        )
        return {
            "portal_id": str(data.get("id") or ""),
            "url": str(data.get("url") or ""),
        }
