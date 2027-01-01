"""
F-44 MCP Gate v3.1 (Open-Core) — Main FastAPI Application Factory.

Provides:
- Transparent drop-in MCP reverse proxy (`/t/{tenant}/s/{server}/mcp`, `/sse`, `/messages`)
  with Tool-Poisoning scan, Rug-Pull schema pinning, Response Secret DLP,
  Lethal-Trifecta session taint tracking, Anti-Salami-Slicing cumulative budgets,
  and DNS-rebinding-proof PinnedIPTransport
- Multi-tenant auth + RBAC management API (`/api/v1/...`)
- Declarative Policy-as-Code GitOps (`/api/v1/policies/export`, `/import`) + dry-run simulator (`/simulate`)
- Prometheus metrics (`/metrics`)
- Slack interactive approvals webhook (`/webhooks/slack/interactive`) & `/f44-kill` slash command
- Real in-process Live Interactive Demo (`/api/v1/demo/...`) built once at startup with FastAPI lifespan
- Honest Apache-2.0 landing page (`/`), workspace dashboard (`/app`), and legal docs (`/legal/*`)
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import csv
import hmac
from datetime import datetime, timedelta, timezone
import html as _html
import io
import json
import logging
import os
from pathlib import Path
import re
import secrets
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import parse_qs, urlparse

from fastapi import BackgroundTasks, Cookie, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
import httpx
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders

from . import __version__
from .approvals import ApprovalCoordinator
from .auth import SESSION_COOKIE_NAME, require_role, resolve_session
from .billing import (
    StripeApiError,
    StripeBillingConfig,
    StripeClient,
    plan_tier_for_price_id,
    verify_stripe_signature,
)
from .crypto import (
    SecretVault,
    generate_opaque_token,
    hash_password,
    sha256_hex,
    verify_password,
)
from .db import Database
from .demo_sandbox import DemoBusyError, DemoSandboxes
from .mailer import Mailer
from .mcp_proxy import McpReverseProxy, is_read_only_tool
from .metrics import MetricsRegistry
from .plans import get_plans, max_servers_for_plan
from .policy import (
    DEFAULT_STARTER_RULES,
    RunawayLoopGuard,
    evaluate_policy,
    matches_tool_pattern,
    validate_arg_conditions,
    validate_tool_pattern,
)
from .security import (
    MAX_REQUEST_BODY_BYTES,
    SlidingWindowRateLimiter,
    SsrfBlockedError,
    add_security_headers,
    assert_safe_upstream_url,
    extract_authoritative_client_ip,
    page_csp,
    public_base_url,
    validate_email,
    validate_slug,
)
from .slack import build_resolved_slack_blocks, verify_slack_signature
from .tool_integrity import compute_tool_schema_hash
from .ui_dashboard import DASHBOARD_HTML, TERMS_CHECKBOX
from .ui_reset import RESET_HTML

logger = logging.getLogger(__name__)


# ============================================================================
# Pydantic Request Schemas
# ============================================================================


class SignupRequest(BaseModel):
    workspace_name: str = Field(min_length=2, max_length=80)
    workspace_slug: Optional[str] = Field(default=None, max_length=48)
    display_name: str = Field(min_length=1, max_length=80)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=10, max_length=128)
    accept_terms: bool = False


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=10, max_length=128)


class CreateMemberRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=10, max_length=128)
    role: Literal["owner", "admin", "approver", "viewer"] = "approver"


class CreateServerRequest(BaseModel):
    slug: str = Field(min_length=3, max_length=48)
    name: str = Field(min_length=1, max_length=100)
    upstream_url: str = Field(min_length=8, max_length=500)
    transport: Literal["streamable_http", "sse"] = "streamable_http"
    headers: Dict[str, str] = Field(default_factory=dict)
    default_action: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"] = "ALLOW"
    default_timeout_seconds: int = Field(default=120, ge=5, le=3600)
    pin_tool_schemas: bool = True
    block_poisoned_tools: bool = True
    dlp_redact_responses: bool = True
    taint_tracking_enabled: bool = True


class CreateTokenRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    server_id: Optional[str] = None
    allowed_tools: List[str] = Field(default_factory=list)
    rate_limit_per_min: int = Field(default=120, ge=1, le=10000)


class CreatePolicyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    server_id: Optional[str] = None
    priority: int = Field(default=100, ge=1, le=10000)
    tool_pattern: str = Field(default="*", min_length=1, max_length=200)
    arg_conditions: List[Dict[str, Any]] = Field(default_factory=list)
    action: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"] = "REQUIRE_APPROVAL"
    timeout_seconds: int = Field(default=120, ge=1, le=3600)
    enabled: bool = True


class UpdatePolicyRequest(BaseModel):
    name: Optional[str] = None
    priority: Optional[int] = Field(default=None, ge=1, le=10000)
    tool_pattern: Optional[str] = None
    arg_conditions: Optional[List[Dict[str, Any]]] = None
    action: Optional[Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]] = None
    timeout_seconds: Optional[int] = Field(default=None, ge=1, le=3600)
    enabled: Optional[bool] = None


class CreateBudgetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    server_id: Optional[str] = None
    tool_pattern: str = Field(default="*", min_length=1, max_length=200)
    arg_path: str = Field(default="__count__", min_length=1, max_length=120)
    max_cumulative_value: float = Field(gt=0)
    window_seconds: int = Field(default=3600, ge=10, le=86400 * 30)
    action: Literal["DENY", "REQUIRE_APPROVAL"] = "REQUIRE_APPROVAL"
    enabled: bool = True


class PolicyBundleImportRequest(BaseModel):
    version: str = Field(default="f44-policy-v1")
    rules: List[Dict[str, Any]] = Field(default_factory=list)
    budgets: List[Dict[str, Any]] = Field(default_factory=list)
    replace_existing: bool = False


class PolicySimulateRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=200)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    server_id: Optional[str] = None
    simulated_taint_level: Literal["CLEAN", "UNTRUSTED_DATA", "INJECTION_DETECTED"] = "CLEAN"


class CreateChannelRequest(BaseModel):
    channel_type: Literal["slack_bot", "slack_webhook", "webhook"]
    name: str = Field(min_length=1, max_length=100)
    config: Dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "DENY", "DENY_KILL"]
    note: str = Field(default="", max_length=500)


class KillSwitchRequest(BaseModel):
    active: bool
    server_id: Optional[str] = None
    reason: str = Field(default="", max_length=300)


class BillingCheckoutRequest(BaseModel):
    plan_tier: Literal["cloud_pro", "cloud_team"]


class DemoCallRequest(BaseModel):
    scenario: Literal[
        "safe_read",
        "destructive_sql",
        "high_value_refund",
        "tool_poisoning",
        "rug_pull",
        "dlp_secret_leak",
        "lethal_trifecta",
        "salami_slicing",
    ]


class DemoDecideRequest(BaseModel):
    approval_id: str = Field(min_length=3, max_length=64)
    decision: Literal["APPROVE", "DENY", "DENY_KILL"]


REPO_URL = "https://github.com/tigerwolf1/f44-mcp-gate"

NOT_FOUND_HTML = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>Page not found — F-44</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f8fa;"
    "color:#0b0d11;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;text-align:center}"
    "a{color:#b84300;font-weight:600}</style></head><body><main><h1>Page not found</h1><p><a href='/'>Go to the homepage</a></p></main></body></html>"
)


def _html_page(html: str, *, analytics: bool = False) -> HTMLResponse:
    return HTMLResponse(html, headers={"Content-Security-Policy": page_csp(html, analytics=analytics)})


class _BodyTooLarge(Exception):
    pass


def _csrf_problem(request: Request) -> str:
    """Returns why a cookie-authenticated API write must be refused, or an empty string."""
    if (
        request.method not in ("POST", "PUT", "PATCH", "DELETE")
        or not request.url.path.startswith("/api/v1/")
        or not request.cookies.get(SESSION_COOKIE_NAME)
        or request.headers.get("authorization")
    ):
        return ""
    if (request.headers.get("sec-fetch-site") or "").lower() == "cross-site":
        return "CSRF_CROSS_SITE_BLOCKED: Cross-site cookie mutation rejected."
    origin_host = urlparse(request.headers.get("origin") or "").netloc.lower()
    req_host = (request.headers.get("host") or "").lower()
    if origin_host and req_host and origin_host != req_host:
        return "CSRF_ORIGIN_MISMATCH: Origin header does not match Host."
    return ""


class RequestGuardMiddleware:
    """
    Body size limit, CSRF check and security headers.

    Plain ASGI on purpose: Starlette's `@app.middleware("http")` hides client disconnects from
    `request.is_disconnected()`, which the proxy needs in order to cancel an abandoned approval.
    Body bytes are counted as they arrive, so leaving out Content-Length does not avoid the limit.
    """

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        seen = 0
        started = False

        async def _receive() -> Any:
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body") or b"")
                if seen > self.max_bytes:
                    raise _BodyTooLarge()
            return msg

        async def _send(msg: Any) -> None:
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
                add_security_headers(MutableHeaders(scope=msg))
            await send(msg)

        too_large = JSONResponse(status_code=413, content={"detail": f"PAYLOAD_TOO_LARGE: Max {self.max_bytes} bytes."})
        request = Request(scope)
        declared = request.headers.get("content-length") or ""
        if declared.isdigit() and int(declared) > self.max_bytes:
            await too_large(scope, receive, _send)
            return
        problem = _csrf_problem(request)
        if problem:
            await JSONResponse(status_code=403, content={"detail": problem})(scope, receive, _send)
            return
        try:
            await self.app(scope, _receive, _send)
        except _BodyTooLarge:
            if started:
                raise
            await too_large(scope, receive, _send)


def _slugify(name: str) -> str:
    cleaned = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    if len(cleaned) < 3:
        cleaned = f"ws-{secrets.token_hex(3)}"
    return cleaned[:40].rstrip("-")


def _build_client_configs(
    proxy_url: str, server_slug: str, token_placeholder: str = "f44_tok_YOUR_TOKEN"
) -> Dict[str, Any]:
    return {
        "claude_code_cli": f'claude mcp add --transport http {server_slug} {proxy_url} --header "Authorization: Bearer {token_placeholder}"',
        "cursor_mcp_json": {
            "mcpServers": {
                server_slug: {
                    "url": proxy_url,
                    "headers": {"Authorization": f"Bearer {token_placeholder}"},
                }
            }
        },
        "claude_desktop_stdio_bridge": {
            "mcpServers": {
                server_slug: {
                    "command": "python3",
                    "args": ["-m", "f44.stdio_bridge", "--url", proxy_url, "--token", token_placeholder],
                }
            }
        },
        "langgraph_python": (
            "from langchain_mcp_adapters.client import MultiServerMCPClient\n"
            f'client = MultiServerMCPClient({{"{server_slug}": {{"transport": "streamable_http", '
            f'"url": "{proxy_url}", "headers": {{"Authorization": "Bearer {token_placeholder}"}}}}}})'
        ),
        "openai_agents_python": (
            "from agents.mcp import MCPServerStreamableHttp\n"
            f'server = MCPServerStreamableHttp(params={{"url": "{proxy_url}", '
            f'"headers": {{"Authorization": "Bearer {token_placeholder}"}}}})'
        ),
    }


def create_app(
    *,
    database_url: Optional[str] = None,
    master_key: Optional[bytes | str] = None,
    enable_rate_limits: bool = True,
    upstream_client: Optional[httpx.AsyncClient] = None,
    allow_private_upstreams_override: Optional[bool] = None,
    notification_http_client: Optional[httpx.AsyncClient] = None,
    stripe_transport: Optional[httpx.AsyncBaseTransport] = None,
    poll_interval_seconds: float = 0.1,
) -> FastAPI:
    if (
        master_key is None
        and not os.environ.get("F44_MASTER_KEY", "").strip()
        and os.environ.get("F44_ALLOW_EPHEMERAL_KEY", "0").strip() != "1"
    ):
        raise RuntimeError(
            "F44_MASTER_KEY is not set. Without it, saved upstream credentials and Slack secrets cannot be decrypted "
            "after a restart and the audit chain stops verifying. Generate one with `openssl rand -hex 32`. "
            "For throwaway local use only, set F44_ALLOW_EPHEMERAL_KEY=1."
        )
    db = Database(database_url=database_url)
    vault = SecretVault(master_key=master_key)
    metrics = MetricsRegistry()
    rate_limiter = SlidingWindowRateLimiter()
    loop_guard = RunawayLoopGuard(
        max_identical_calls=int(os.environ.get("F44_LOOP_MAX_CALLS", "5")),
        window_seconds=float(os.environ.get("F44_LOOP_WINDOW_SECONDS", "30")),
    )
    approvals = ApprovalCoordinator(
        db=db,
        vault=vault,
        metrics=metrics,
        poll_interval_seconds=poll_interval_seconds,
        http_client=notification_http_client,
    )
    proxy = McpReverseProxy(
        db=db,
        vault=vault,
        approvals=approvals,
        rate_limiter=rate_limiter,
        loop_guard=loop_guard,
        metrics=metrics,
        upstream_client=upstream_client,
        allow_private_upstreams_override=allow_private_upstreams_override,
    )

    demo = DemoSandboxes(vault=vault, poll_interval_seconds=poll_interval_seconds)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        await approvals.start_pg_listener()
        try:
            yield
        finally:
            await approvals.stop_pg_listener()
            await demo.aclose()
            db.close()

    docs_enabled = os.environ.get("F44_OPENAPI_DOCS", "0").strip() == "1"
    app = FastAPI(
        title="F-44 Transparent MCP Reverse Proxy & HITL Gate",
        version=__version__,
        description=(
            "Open-core Apache-2.0 drop-in MCP reverse proxy with synchronous Slack/webhook "
            "approvals, instant kill switch, tool-poisoning & rug-pull defense, Lethal-Trifecta "
            "session taint tracking, Anti-Salami-Slicing budgets, response secret DLP scrubbing, "
            "and DNS-rebinding-proof PinnedIPTransport."
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.db = db
    app.state.demo = demo
    app.state.vault = vault
    app.state.approvals = approvals
    app.state.proxy = proxy
    app.state.metrics = metrics
    app.state.rate_limiter = rate_limiter
    app.state.enable_rate_limits = enable_rate_limits

    def _rl(request: Request, bucket: str, limit: int, window: float = 60.0) -> None:
        if not app.state.enable_rate_limits:
            return
        ip = extract_authoritative_client_ip(
            dict(request.headers), request.client.host if request.client else None
        )
        ok, retry = rate_limiter.check(ip, bucket, limit, window)
        if not ok:
            raise HTTPException(
                status_code=429,
                detail=f"RATE_LIMIT_EXCEEDED: Too many requests. Retry in {retry}s.",
            )

    app.add_middleware(RequestGuardMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)

    @app.exception_handler(404)
    async def _not_found(request: Request, exc: Exception) -> Response:
        if request.method == "GET" and "text/html" in (request.headers.get("accept") or ""):
            return HTMLResponse(NOT_FOUND_HTML, status_code=404)
        return JSONResponse(status_code=404, content={"detail": getattr(exc, "detail", "Not Found")})

    # ========================================================================
    # Pages, Assets & Prometheus Metrics
    # ========================================================================

    root_dir = Path(__file__).resolve().parent.parent

    # For a hosted service with its own Terms: new workspaces must accept them, and the version is recorded.
    terms_version = ""
    dashboard_html = DASHBOARD_HTML
    if os.environ.get("F44_REQUIRE_TERMS", "0").strip() == "1":
        found = re.search(r"^Version (\S+),", (root_dir / "TERMS_OF_SERVICE.md").read_text(encoding="utf-8"), re.M)
        if found is None:
            raise RuntimeError("F44_REQUIRE_TERMS=1 but TERMS_OF_SERVICE.md has no 'Version X,' line.")
        terms_version = found.group(1)
        dashboard_html = DASHBOARD_HTML.replace("<!-- TERMS -->", TERMS_CHECKBOX)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def landing_page() -> HTMLResponse:
        idx = root_dir / "index.html"
        if idx.is_file():
            return _html_page(idx.read_text(encoding="utf-8"), analytics=True)
        return _html_page(dashboard_html)

    @app.get("/app", response_class=HTMLResponse, include_in_schema=False)
    @app.get("/console", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard_page() -> HTMLResponse:
        return _html_page(dashboard_html)

    @app.get("/reset", response_class=HTMLResponse, include_in_schema=False)
    async def reset_page() -> HTMLResponse:
        return _html_page(RESET_HTML)

    @app.get("/robots.txt", include_in_schema=False)
    async def robots_txt(request: Request) -> Response:
        body = f"User-agent: *\nDisallow: /api/\nDisallow: /app\nDisallow: /reset\nDisallow: /t/\n\nSitemap: {public_base_url(request)}/sitemap.xml\n"
        return Response(content=body, media_type="text/plain; charset=utf-8")

    @app.get("/sitemap.xml", include_in_schema=False)
    async def sitemap_xml(request: Request) -> Response:
        base = _html.escape(public_base_url(request))
        urls = "".join(f"<url><loc>{base}{p}</loc></url>" for p in ("/", "/legal/terms", "/legal/privacy", "/legal/license"))
        return Response(
            content=f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>',
            media_type="application/xml",
        )

    @app.get("/.well-known/security.txt", include_in_schema=False)
    async def security_txt(request: Request) -> Response:
        contact = os.environ.get("F44_SECURITY_CONTACT", "").strip() or f"{REPO_URL}/security/advisories/new"
        expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")
        body = (
            f"Contact: {contact}\nExpires: {expires}\nPreferred-Languages: en\n"
            f"Canonical: {public_base_url(request)}/.well-known/security.txt\n"
        )
        return Response(content=body, media_type="text/plain; charset=utf-8")

    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics(authorization: Optional[str] = Header(default=None)) -> Response:
        # These counters cover every workspace on the instance, so a workspace login is not enough.
        if os.environ.get("F44_METRICS_PUBLIC", "0").strip() != "1":
            metrics_token = os.environ.get("F44_METRICS_TOKEN", "").strip()
            if not metrics_token:
                raise HTTPException(status_code=404, detail="Not Found")
            supplied = (authorization or "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode("utf-8"), metrics_token.encode("utf-8")):
                raise HTTPException(status_code=401, detail="METRICS_TOKEN_REQUIRED.")
        return Response(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        p = root_dir / "favicon.ico"
        if p.is_file():
            return Response(content=p.read_bytes(), media_type="image/x-icon")
        return Response(status_code=204)

    @app.get("/v1/assets/logo.svg", include_in_schema=False)
    async def logo_svg() -> Response:
        p = root_dir / "f44_prism_logo.svg"
        if p.is_file():
            return Response(content=p.read_bytes(), media_type="image/svg+xml")
        return Response(status_code=204)

    @app.get("/v1/assets/hero-gates.jpg", include_in_schema=False)
    async def hero_gates_jpg() -> Response:
        p = root_dir / "f44_hero_gates.jpg"
        if p.is_file():
            return Response(
                content=p.read_bytes(),
                media_type="image/jpeg",
                headers={"Cache-Control": "public, max-age=86400"},
            )
        return Response(status_code=204)

    @app.get("/v1/assets/f-tile-bg.jpg", include_in_schema=False)
    async def f_tile_bg_jpg() -> Response:
        p = root_dir / "f44_tile_bg.jpg"
        if p.is_file():
            return Response(
                content=p.read_bytes(),
                media_type="image/jpeg",
                headers={"Cache-Control": "public, max-age=86400"},
            )
        return Response(status_code=204)

    @app.get("/v1/assets/og-card.jpg", include_in_schema=False)
    async def og_card_jpg() -> Response:
        p = root_dir / "f44_og_card.jpg"
        if p.is_file():
            return Response(
                content=p.read_bytes(),
                media_type="image/jpeg",
                headers={"Cache-Control": "public, max-age=86400"},
            )
        return Response(status_code=204)

    @app.get("/v1/assets/f44-reel.mp4", include_in_schema=False)
    async def f44_reel_mp4() -> Response:
        p = root_dir / "f44_demo_reel.mp4"
        if p.is_file():
            return FileResponse(
                p,
                media_type="video/mp4",
                headers={"Cache-Control": "public, max-age=86400"},
            )
        return Response(status_code=404)

    def _render_md_doc(filename: str, title: str) -> HTMLResponse:
        p = root_dir / filename
        if not p.is_file():
            raise HTTPException(status_code=404, detail=f"{filename} not found.")
        body = _html.escape(p.read_text(encoding="utf-8"))
        esc_title = _html.escape(title)
        return _html_page(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{esc_title} — F-44 | Agentic AI Proxy</title>"
            "<link rel='icon' href='/favicon.ico'>"
            "<style>"
            "*{box-sizing:border-box}"
            "html{margin:0;padding:0;background:#f6f8fa}"
            "body{margin:0;padding:0;min-height:100vh;position:relative;isolation:isolate;background:transparent;color:#0b0d11;"
            "font-family:-apple-system,BlinkMacSystemFont,'SF Pro Display','Segoe UI',Inter,Helvetica,Arial,sans-serif;"
            "line-height:1.55;-webkit-font-smoothing:antialiased}"
            "body::before{content:'';position:fixed;inset:0;z-index:-2;pointer-events:none;"
            "background-color:transparent;"
            "background-image:url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120' viewBox='0 0 120 120'%3E%3Cg fill='none' stroke='%230f172a' stroke-opacity='0.07' stroke-width='1'%3E%3Cpath d='M0 24h36l12 12h72M0 84h52l14-14h54M30 0v28l12 12v80M90 0v54l-14 14v52'/%3E%3Ccircle cx='36' cy='24' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='90' cy='54' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='52' cy='84' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='42' cy='40' r='2' fill='%23d4af37' fill-opacity='0.38' stroke='none'/%3E%3C/g%3E%3C/svg%3E\");"
            "background-size:240px 240px}"
            "body::after{content:'';position:fixed;inset:0;z-index:-1;pointer-events:none;"
            "background-image:linear-gradient(180deg,#f6f8fa 0%,rgba(246,248,250,0.92) 22%,rgba(246,248,250,0) 44%),linear-gradient(100deg,rgba(246,248,250,0.90) 0%,rgba(246,248,250,0.35) 52%,rgba(246,248,250,0.0) 70%),url('/v1/assets/f-tile-bg.jpg');"
            "background-size:cover,cover,min(1180px,80vw) auto;background-position:center,center,calc(100% + 110px) bottom;background-repeat:no-repeat;opacity:0.98}"
            ".nav-shell{position:sticky;top:14px;z-index:20;padding:0 20px;margin-top:14px}"
            ".topbar{max-width:980px;margin:0 auto;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;"
            "padding:10px 14px 10px 18px;border-radius:14px;background:rgba(255,255,255,0.88);"
            "backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);"
            "border:1px solid rgba(255,255,255,0.92);box-shadow:0 8px 28px rgba(15,23,42,0.06)}"
            ".brand{display:flex;align-items:center;gap:9px;font-weight:700;font-size:15px;color:#0b0d11;text-decoration:none;letter-spacing:-0.02em}"
            ".sep{color:rgba(15,23,42,0.22);font-weight:400}"
            ".back{display:inline-flex;align-items:center;gap:6px;padding:7px 14px;border-radius:999px;"
            "border:1.25px solid #0b0d11;background:#fff;color:#0b0d11;text-decoration:none;font-size:13px;font-weight:600}"
            ".back:hover{background:#0b0d11;color:#fff}"
            ".wrap{max-width:980px;margin:28px auto 64px;padding:0 20px}"
            ".doc{background:rgba(255,255,255,0.90);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);"
            "border:1px solid rgba(15,23,42,0.09);border-radius:16px;padding:32px;box-shadow:0 14px 36px rgba(15,23,42,0.055)}"
            ".eyebrow{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#f25c05;margin-bottom:8px}"
            "h1{margin:0 0 20px;font-size:clamp(24px,3vw,32px);letter-spacing:-0.03em;color:#0b0d11}"
            "pre{margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;line-height:1.65;color:#1f2937}"
            "</style></head><body>"
            "<div class='nav-shell'><nav class='topbar'>"
            "<a class='brand' href='/'><svg width='22' height='22' viewBox='0 0 24 24' fill='none'><path d='M4 3H20L18.2 7.2H8.8V10.6H16.6L14.9 14.6H8.8V21H4V3Z' fill='#F25C05'/></svg>"
            "<span>F-44</span><span class='sep'>|</span><span style='font-weight:500'>Agentic AI Proxy</span></a>"
            "<a class='back' href='/'>&larr; Back to agenticaiproxy.com</a>"
            "</nav></div>"
            f"<main class='wrap'><article class='doc'><div class='eyebrow'>Legal &amp; Governance</div><h1>{esc_title}</h1><pre>{body}</pre></article></main>"
            "</body></html>",
            analytics=True,
        )

    @app.get("/legal/license", response_class=HTMLResponse, include_in_schema=False)
    async def legal_license() -> HTMLResponse:
        return _render_md_doc("LICENSE", "Apache-2.0 Open-Core License")

    @app.get("/legal/terms", response_class=HTMLResponse, include_in_schema=False)
    async def legal_terms() -> HTMLResponse:
        return _render_md_doc("TERMS_OF_SERVICE.md", "Terms of Service")

    @app.get("/legal/privacy", response_class=HTMLResponse, include_in_schema=False)
    async def legal_privacy() -> HTMLResponse:
        return _render_md_doc("PRIVACY_POLICY.md", "Privacy Policy")

    # ========================================================================
    # Health & Honest Open-Core Plans
    # ========================================================================

    @app.get("/api/v1/health")
    @app.get("/v1/health")
    async def health() -> Dict[str, Any]:
        try:
            db.ping()
        except Exception as exc:
            raise HTTPException(status_code=503, detail="DATABASE_UNAVAILABLE") from exc
        return {"status": "ONLINE", "version": __version__}

    @app.get("/api/v1/plans")
    async def list_plans() -> Dict[str, Any]:
        return {"plans": get_plans()}

    # ========================================================================
    # Stripe Billing (Checkout, Portal & Signed Idempotent Webhooks)
    # ========================================================================

    @app.get("/api/v1/billing/status")
    async def billing_status(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        tenant_id = str(ses["tenant_id"])
        cfg = StripeBillingConfig.from_env()
        billing = db.get_tenant_billing(tenant_id)
        plans = []
        for p in get_plans():
            entry = dict(p)
            pid = str(entry.get("id") or "")
            if pid in ("cloud_pro", "cloud_team"):
                entry["price_configured"] = bool(cfg.price_id_for_tier(pid))
                entry["checkout_ready"] = bool(cfg.secret_key and cfg.price_id_for_tier(pid))
            plans.append(entry)
        return {
            "billing": billing,
            "stripe_mode": cfg.mode(),
            "checkout_configured": cfg.checkout_configured,
            "webhook_configured": cfg.webhook_configured,
            "missing_env": cfg.missing_env(),
            "plans": plans,
        }

    @app.post("/api/v1/billing/checkout")
    async def create_billing_checkout(
        req: BillingCheckoutRequest,
        request: Request,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        cfg = StripeBillingConfig.from_env()
        price_id = cfg.price_id_for_tier(req.plan_tier)
        if not cfg.secret_key or not price_id:
            raise HTTPException(
                status_code=503,
                detail="STRIPE_NOT_CONFIGURED: Set STRIPE_SECRET_KEY and the target STRIPE_PRICE_* env var.",
            )

        tenant_id = str(ses["tenant_id"])
        tenant_slug = str(ses["tenant_slug"])
        billing = db.get_tenant_billing(tenant_id)
        client = StripeClient(cfg, transport=stripe_transport)
        base_url = public_base_url(request)

        async def _checkout(existing_customer_id: Optional[str]) -> Dict[str, Any]:
            customer_id = await client.ensure_customer(
                tenant_id=tenant_id,
                tenant_slug=tenant_slug,
                email=str(ses["email"]),
                existing_customer_id=existing_customer_id,
            )
            if customer_id != billing.get("stripe_customer_id"):
                db.upsert_tenant_billing(tenant_id, stripe_customer_id=customer_id)
            return await client.create_checkout_session(
                customer_id=customer_id,
                price_id=price_id,
                tenant_id=tenant_id,
                plan_tier=req.plan_tier,
                success_url=f"{base_url}/app?billing=success",
                cancel_url=f"{base_url}/app?billing=canceled",
            )

        try:
            # Checkout always starts a new subscription, so a second one would bill the customer twice.
            sub_id = str(billing.get("stripe_subscription_id") or "")
            if sub_id and await client.subscription_is_running(sub_id, str(billing.get("subscription_status") or "")):
                raise HTTPException(
                    status_code=409,
                    detail="ALREADY_SUBSCRIBED: This workspace already pays for a plan. Press Manage Subscription to change or cancel it.",
                )
            try:
                session = await _checkout(billing.get("stripe_customer_id") or None)
            except StripeApiError as exc:
                if not exc.customer_missing:
                    raise
                # No customer means no subscription either, so the plan saved with it was never paid for here.
                db.upsert_tenant_billing(
                    tenant_id, stripe_subscription_id="", subscription_status="none", plan_tier="cloud_free"
                )
                session = await _checkout(None)
        except StripeApiError as exc:
            raise HTTPException(status_code=502 if exc.status_code >= 500 else exc.status_code, detail=exc.message) from exc

        return {
            "session_id": session["session_id"],
            "url": session["url"],
            "plan_tier": req.plan_tier,
            "stripe_mode": cfg.mode(),
        }

    @app.post("/api/v1/billing/portal")
    async def create_billing_portal(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        cfg = StripeBillingConfig.from_env()
        if not cfg.secret_key:
            raise HTTPException(
                status_code=503,
                detail="STRIPE_NOT_CONFIGURED: STRIPE_SECRET_KEY is not configured.",
            )
        tenant_id = str(ses["tenant_id"])
        billing = db.get_tenant_billing(tenant_id)
        customer_id = str(billing.get("stripe_customer_id") or "")
        if not customer_id:
            raise HTTPException(
                status_code=400,
                detail="NO_STRIPE_CUSTOMER: Start a subscription checkout before opening the billing portal.",
            )
        client = StripeClient(cfg, transport=stripe_transport)
        try:
            portal = await client.create_portal_session(
                customer_id=customer_id,
                return_url=f"{public_base_url(request)}/app?tab=billing",
            )
        except StripeApiError as exc:
            if exc.customer_missing:
                raise HTTPException(
                    status_code=409,
                    detail="STRIPE_CUSTOMER_MISSING: Stripe has no record of this customer for the key in use, for example "
                    "because it was created in test mode. Press Upgrade to start a new subscription.",
                ) from exc
            raise HTTPException(status_code=502 if exc.status_code >= 500 else exc.status_code, detail=exc.message) from exc
        return portal

    @app.post("/webhooks/stripe")
    async def stripe_webhook(request: Request) -> JSONResponse:
        cfg = StripeBillingConfig.from_env()
        if not cfg.webhook_secret:
            raise HTTPException(
                status_code=503,
                detail="STRIPE_WEBHOOK_NOT_CONFIGURED: STRIPE_WEBHOOK_SECRET is not set.",
            )
        raw_body = await request.body()
        sig_header = request.headers.get("stripe-signature")
        if not verify_stripe_signature(
            raw_body=raw_body,
            sig_header=sig_header,
            webhook_secret=cfg.webhook_secret,
        ):
            raise HTTPException(status_code=400, detail="INVALID_STRIPE_SIGNATURE.")

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid Stripe webhook JSON payload.") from exc

        event_id = str(event.get("id") or "").strip()
        event_type = str(event.get("type") or "").strip()
        if not event_id or not event_type:
            raise HTTPException(status_code=400, detail="Missing Stripe event id or type.")

        obj = (event.get("data") or {}).get("object") or {}
        metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        sub_details = obj.get("subscription_details") if isinstance(obj.get("subscription_details"), dict) else {}
        sub_details_meta = (
            sub_details.get("metadata")
            if isinstance(sub_details.get("metadata"), dict)
            else {}
        )
        customer_id = str(obj.get("customer") or "").strip()
        tenant_id = str(
            metadata.get("tenant_id")
            or obj.get("client_reference_id")
            or sub_details_meta.get("tenant_id")
            or ""
        ).strip()
        if not tenant_id and customer_id:
            tenant_id = db.get_tenant_id_by_stripe_customer(customer_id) or ""

        if db.stripe_webhook_event_seen(event_id):
            return JSONResponse({"received": True, "duplicate": True, "event_id": event_id})

        if tenant_id and db.get_tenant_by_id(tenant_id) is not None:
            meta_plan = str(metadata.get("plan_tier") or sub_details_meta.get("plan_tier") or "").strip()
            if meta_plan not in ("cloud_free", "cloud_pro", "cloud_team", "enterprise"):
                meta_plan = ""

            if event_type == "checkout.session.completed":
                sub_id = str(obj.get("subscription") or "").strip() or None
                db.upsert_tenant_billing(
                    tenant_id,
                    stripe_customer_id=customer_id or None,
                    stripe_subscription_id=sub_id,
                    subscription_status="active",
                    plan_tier=meta_plan or None,
                )
            elif event_type in ("customer.subscription.created", "customer.subscription.updated"):
                sub_id = str(obj.get("id") or "").strip() or None
                sub_status = str(obj.get("status") or "").strip().lower() or "active"
                items_data = ((obj.get("items") or {}).get("data") or [])
                price_id = ""
                if items_data and isinstance(items_data[0], dict):
                    price_obj = items_data[0].get("price") or {}
                    if isinstance(price_obj, dict):
                        price_id = str(price_obj.get("id") or "").strip()
                mapped_tier = plan_tier_for_price_id(price_id, cfg) or (meta_plan or None)
                cpe_raw = obj.get("current_period_end")
                if cpe_raw is None and items_data and isinstance(items_data[0], dict):
                    cpe_raw = items_data[0].get("current_period_end")  # where newer Stripe API versions put it
                cpe = float(cpe_raw) if isinstance(cpe_raw, (int, float)) else None
                cap = bool(obj.get("cancel_at_period_end")) if "cancel_at_period_end" in obj else None
                next_plan: Optional[str] = None
                if sub_status in ("active", "trialing") and mapped_tier:
                    next_plan = mapped_tier
                elif sub_status in ("canceled", "unpaid", "incomplete_expired"):
                    next_plan = "cloud_free"
                db.upsert_tenant_billing(
                    tenant_id,
                    stripe_customer_id=customer_id or None,
                    stripe_subscription_id=sub_id,
                    stripe_price_id=price_id or None,
                    subscription_status=sub_status,
                    current_period_end=cpe,
                    cancel_at_period_end=cap,
                    plan_tier=next_plan,
                )
            elif event_type == "customer.subscription.deleted":
                sub_id = str(obj.get("id") or "").strip() or None
                db.upsert_tenant_billing(
                    tenant_id,
                    stripe_customer_id=customer_id or None,
                    stripe_subscription_id=sub_id,
                    subscription_status="canceled",
                    cancel_at_period_end=False,
                    plan_tier="cloud_free",
                )
            elif event_type == "invoice.payment_failed":
                sub_id = str(obj.get("subscription") or "").strip() or None
                db.upsert_tenant_billing(
                    tenant_id,
                    stripe_customer_id=customer_id or None,
                    stripe_subscription_id=sub_id,
                    subscription_status="past_due",
                )

            db.append_audit_log(
                vault=vault,
                tenant_id=tenant_id,
                mcp_method="billing/stripe_webhook",
                tool_name=event_type,
                decision="ALLOW",
                reason=f"Processed Stripe event {event_id}",
            )

        # Recorded last: if anything above fails, Stripe's retry is processed instead of being skipped as a duplicate.
        db.record_stripe_webhook_event(event_id, event_type, tenant_id)
        return JSONResponse(
            {
                "received": True,
                "duplicate": False,
                "event_id": event_id,
                "event_type": event_type,
                "tenant_id": tenant_id or None,
            }
        )

    # ========================================================================
    # Auth & Multi-Tenant RBAC
    # ========================================================================

    def _set_session_cookie(response: Response, raw_token: str, request: Request) -> None:
        is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            samesite="lax",
            secure=is_https,
            max_age=86400 * 7,
            path="/",
        )

    @app.post("/api/v1/auth/signup")
    async def signup(req: SignupRequest, request: Request, response: Response) -> Dict[str, Any]:
        if os.environ.get("F44_ALLOW_SIGNUP", "1").strip() == "0":
            raise HTTPException(
                status_code=403,
                detail="SIGNUP_DISABLED: Public workspace registration is disabled on this instance.",
            )
        _rl(request, "auth_signup", limit=15, window=60.0)
        if terms_version and not req.accept_terms:
            raise HTTPException(
                status_code=400,
                detail=f"TERMS_NOT_ACCEPTED: Read {public_base_url(request)}/legal/terms and send accept_terms=true.",
            )
        try:
            email = validate_email(req.email)
            slug = validate_slug(req.workspace_slug or _slugify(req.workspace_name), "workspace_slug")
            pw_hash = hash_password(req.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if db.get_user_by_email(email) is not None:
            raise HTTPException(status_code=409, detail="EMAIL_ALREADY_REGISTERED.")
        if db.get_tenant_by_slug(slug) is not None:
            slug = f"{slug[:40]}-{secrets.token_hex(2)}"

        tenant, user = db.create_tenant_with_owner(
            slug=slug,
            name=req.workspace_name.strip(),
            email=email,
            password_hash=pw_hash,
            display_name=req.display_name.strip(),
        )
        if terms_version:
            db.append_audit_log(
                vault=vault,
                tenant_id=str(tenant["id"]),
                mcp_method="auth/accept_terms",
                decision="ALLOW",
                reason=f"{email} accepted Terms of Service version {terms_version}",
            )
        for rule in DEFAULT_STARTER_RULES:
            db.create_policy_rule(
                tenant_id=str(tenant["id"]),
                server_id=None,
                priority=rule["priority"],
                name=rule["name"],
                tool_pattern=rule["tool_pattern"],
                arg_conditions=rule["arg_conditions"],
                action=rule["action"],
                timeout_seconds=rule["timeout_seconds"],
            )

        raw_ses, _, ses_hash = generate_opaque_token("f44_ses")
        db.create_session(user_id=str(user["id"]), tenant_id=str(tenant["id"]), token_hash=ses_hash)
        _set_session_cookie(response, raw_ses, request)
        return {"session_token": raw_ses, "session": db.get_active_session_by_hash(ses_hash)}

    @app.post("/api/v1/auth/login")
    async def login(req: LoginRequest, request: Request, response: Response) -> Dict[str, Any]:
        _rl(request, "auth_login", limit=20, window=60.0)
        try:
            email = validate_email(req.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        user = db.get_user_by_email(email)
        if user is None or not verify_password(req.password, str(user["password_hash"])):
            raise HTTPException(status_code=401, detail="INVALID_CREDENTIALS.")
        memberships = db.get_user_memberships(str(user["id"]))
        if not memberships:
            raise HTTPException(status_code=403, detail="NO_WORKSPACE_MEMBERSHIP.")
        tenant_id = str(memberships[0]["tenant_id"])
        raw_ses, _, ses_hash = generate_opaque_token("f44_ses")
        db.create_session(user_id=str(user["id"]), tenant_id=tenant_id, token_hash=ses_hash)
        _set_session_cookie(response, raw_ses, request)
        return {"session_token": raw_ses, "session": db.get_active_session_by_hash(ses_hash)}

    def _send_mail_logged(mailer: Mailer, user_id: str, to: str, subject: str, text: str) -> None:
        try:
            mailer.send(to, subject, text)
        except Exception:
            logger.exception("Could not send '%s' to user %s", subject, user_id)

    def _start_password_reset(mailer: Mailer, base: str, email: str) -> None:
        user = db.get_user_by_email(email)
        if user is None or not user["is_active"]:
            return
        raw, _, token_hash = generate_opaque_token("f44_rst")
        if not db.create_password_reset(str(user["id"]), token_hash):
            return
        _send_mail_logged(
            mailer, str(user["id"]), email, "Reset your F-44 password",
            f"Someone asked to reset the password for {email} at {base}.\n\n"
            f"To choose a new password, open this link within 30 minutes. It works once.\n\n{base}/reset#token={raw}\n\n"
            "If this wasn't you, ignore this email. Your password has not changed.\n",
        )

    @app.post("/api/v1/auth/password/forgot")
    async def forgot_password(req: ForgotPasswordRequest, request: Request, background: BackgroundTasks) -> Dict[str, Any]:
        _rl(request, "auth_forgot", limit=10, window=900.0)
        mailer = Mailer.from_env()
        # The link must use a fixed address. Taking it from the Host header would let an attacker
        # send a real user a link that hands the token to the attacker's site.
        base = os.environ.get("F44_PUBLIC_BASE_URL", "").strip().rstrip("/")
        if mailer is None or not base:
            raise HTTPException(
                status_code=503,
                detail="PASSWORD_RESET_UNAVAILABLE: This server is not set up to send email. Contact whoever runs it.",
            )
        try:
            email = validate_email(req.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        # Looked up after the reply is sent, so neither the reply nor its timing shows who has an account.
        background.add_task(_start_password_reset, mailer, base, email)
        return {"status": "ACCEPTED", "message": "If that email has an account, a reset link is on its way. It works for 30 minutes."}

    @app.post("/api/v1/auth/password/reset")
    async def reset_password(
        req: ResetPasswordRequest, request: Request, response: Response, background: BackgroundTasks
    ) -> Dict[str, Any]:
        _rl(request, "auth_reset", limit=20, window=900.0)
        new_hash = await asyncio.to_thread(hash_password, req.password)
        user = db.use_password_reset(sha256_hex(req.token), new_hash)
        if user is None:
            raise HTTPException(status_code=400, detail="RESET_LINK_INVALID: This link has expired or was already used.")
        email = str(user["email"])
        for m in db.get_user_memberships(str(user["id"])):
            db.append_audit_log(
                vault=vault,
                tenant_id=str(m["tenant_id"]),
                mcp_method="auth/password_reset",
                decision="ALLOW",
                reason=f"{email} set a new password with an emailed link; their sessions were ended",
            )
        mailer = Mailer.from_env()
        if mailer is not None:
            background.add_task(
                _send_mail_logged, mailer, str(user["id"]), email, "Your F-44 password was changed",
                f"The password for {email} was just changed, and every device was signed out.\n\n"
                "If this wasn't you, reset your password again now and check who else can open your email.\n",
            )
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return {"status": "PASSWORD_CHANGED"}

    @app.post("/api/v1/auth/logout")
    async def logout(
        response: Response,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        from .auth import extract_session_token

        raw = extract_session_token(authorization, f44_session)
        if raw:
            db.revoke_session_by_hash(sha256_hex(raw))
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return {"status": "LOGGED_OUT"}

    @app.get("/api/v1/auth/me")
    async def auth_me(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        return resolve_session(db, authorization, f44_session)

    @app.get("/api/v1/members")
    async def list_members(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"members": db.list_tenant_members(str(ses["tenant_id"]))}

    @app.post("/api/v1/members")
    async def add_member(
        req: CreateMemberRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        try:
            email = validate_email(req.email)
            pw_hash = hash_password(req.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        current = next((m for m in db.list_tenant_members(str(ses["tenant_id"])) if m["email"] == email), None)
        _guard_owner_change(ses, current, new_role=req.role)
        return {
            "member": db.add_tenant_member(
                tenant_id=str(ses["tenant_id"]),
                email=email,
                password_hash=pw_hash,
                display_name=req.display_name.strip(),
                role=req.role,
            )
        }

    def _guard_owner_change(ses: Dict[str, Any], current: Optional[Dict[str, Any]], new_role: Optional[str]) -> None:
        """Only an owner can grant, change or remove the owner role, and the last owner cannot be lost."""
        was_owner = current is not None and current["role"] == "owner"
        if was_owner or new_role == "owner":
            require_role(ses, {"owner"})
        if was_owner and new_role != "owner":
            owners = [m for m in db.list_tenant_members(str(ses["tenant_id"])) if m["role"] == "owner"]
            if len(owners) < 2:
                raise HTTPException(status_code=409, detail="LAST_OWNER: Add another owner first.")

    @app.delete("/api/v1/members/{user_id}")
    async def remove_member(
        user_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tenant_id = str(ses["tenant_id"])
        current = next((m for m in db.list_tenant_members(tenant_id) if str(m["user_id"]) == user_id), None)
        if current is None:
            raise HTTPException(status_code=404, detail="Member not found.")
        _guard_owner_change(ses, current, new_role=None)
        db.remove_tenant_member(tenant_id, user_id)
        db.append_audit_log(
            vault=vault,
            tenant_id=tenant_id,
            mcp_method="admin/remove_member",
            decision="ALLOW",
            reason=f"{current['email']} removed by {ses['email']}",
        )
        return {"removed": True, "user_id": user_id}

    # ========================================================================
    # Upstream MCP Servers & Tool Integrity Pins
    # ========================================================================

    def _serialize_server(srv: Dict[str, Any], tenant_slug: str, base_url: str) -> Dict[str, Any]:
        suffix = "/mcp" if srv.get("transport") == "streamable_http" else "/sse"
        proxy_url = f"{base_url.rstrip('/')}/t/{tenant_slug}/s/{srv['slug']}{suffix}"
        return {
            "id": srv["id"],
            "slug": srv["slug"],
            "name": srv["name"],
            "transport": srv["transport"],
            "upstream_url": srv["upstream_url"],
            "has_encrypted_headers": bool(srv.get("encrypted_headers")),
            "kill_switch_active": bool(srv.get("kill_switch_active")),
            "default_action": srv["default_action"],
            "default_timeout_seconds": srv["default_timeout_seconds"],
            "pin_tool_schemas": bool(srv.get("pin_tool_schemas", 1)),
            "block_poisoned_tools": bool(srv.get("block_poisoned_tools", 1)),
            "dlp_redact_responses": bool(srv.get("dlp_redact_responses", 1)),
            "taint_tracking_enabled": bool(srv.get("taint_tracking_enabled", 1)),
            "proxy_url": proxy_url,
            "client_configs": _build_client_configs(proxy_url, str(srv["slug"])),
            "created_at": srv["created_at"],
        }

    @app.get("/api/v1/servers")
    async def list_servers(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        rows = db.list_upstream_servers(str(ses["tenant_id"]))
        base = public_base_url(request)
        return {"servers": [_serialize_server(r, str(ses["tenant_slug"]), base) for r in rows]}

    @app.post("/api/v1/servers")
    async def create_server(
        req: CreateServerRequest,
        request: Request,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tenant_id = str(ses["tenant_id"])
        try:
            slug = validate_slug(req.slug, "server slug")
            allow_priv = allow_private_upstreams_override is True
            safe_url, _, _ = assert_safe_upstream_url(
                req.upstream_url,
                allow_private=True if allow_priv else None,
                check_dns=not allow_priv,
            )
        except (ValueError, SsrfBlockedError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if db.get_upstream_server_by_slug(tenant_id, slug) is not None:
            raise HTTPException(status_code=409, detail=f"Server slug '{slug}' already exists.")

        limit = max_servers_for_plan(str(ses["plan_tier"]))
        if limit is not None and len(db.list_upstream_servers(tenant_id)) >= limit:
            raise HTTPException(
                status_code=402,
                detail=f"PLAN_LIMIT: This plan includes {limit} MCP servers. Upgrade in the Billing tab to add more.",
            )

        enc_headers = vault.encrypt_json(req.headers, aad=tenant_id) if req.headers else ""
        srv = db.create_upstream_server(
            tenant_id=tenant_id,
            slug=slug,
            name=req.name.strip(),
            upstream_url=safe_url,
            transport=req.transport,
            encrypted_headers=enc_headers,
            default_action=req.default_action,
            default_timeout_seconds=req.default_timeout_seconds,
            pin_tool_schemas=req.pin_tool_schemas,
            block_poisoned_tools=req.block_poisoned_tools,
            dlp_redact_responses=req.dlp_redact_responses,
            taint_tracking_enabled=req.taint_tracking_enabled,
        )
        return {"server": _serialize_server(srv, str(ses["tenant_slug"]), public_base_url(request))}

    @app.delete("/api/v1/servers/{server_id}")
    async def delete_server(
        server_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        if not db.delete_upstream_server(str(ses["tenant_id"]), server_id):
            raise HTTPException(status_code=404, detail="Server not found.")
        return {"deleted": True, "server_id": server_id}

    @app.get("/api/v1/servers/{server_id}/tools")
    async def list_server_pinned_tools(
        server_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        if db.get_upstream_server_by_id(str(ses["tenant_id"]), server_id) is None:
            raise HTTPException(status_code=404, detail="Server not found.")
        return {"tools": db.list_pinned_tool_schemas(str(ses["tenant_id"]), server_id)}

    @app.post("/api/v1/servers/{server_id}/tools/{tool_name:path}/repin")
    async def repin_tool_schema(
        server_id: str,
        tool_name: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tenant_id = str(ses["tenant_id"])
        existing = db.get_pinned_tool_schema(tenant_id, server_id, tool_name)
        if existing is None:
            raise HTTPException(status_code=404, detail="Tool pin record not found.")
        last_schema = json.loads(existing.get("last_seen_schema_json") or "{}")
        new_hash = compute_tool_schema_hash(last_schema)
        updated = db.upsert_pinned_tool_schema(
            tenant_id=tenant_id,
            server_id=server_id,
            tool_name=tool_name,
            schema_sha256=new_hash,
            status="PINNED",
            findings=[],
            last_seen_schema=last_schema,
            overwrite_hash=True,
        )
        db.append_audit_log(
            vault=vault,
            tenant_id=tenant_id,
            server_id=server_id,
            mcp_method="admin/repin_tool",
            tool_name=tool_name,
            args_sha256=new_hash,
            decision="ALLOW",
            reason=f"Tool re-pinned manually by {ses['email']}",
        )
        return {"tool": updated}

    # ========================================================================
    # Scoped Proxy Tokens
    # ========================================================================

    @app.get("/api/v1/tokens")
    async def list_tokens(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"tokens": db.list_proxy_tokens(str(ses["tenant_id"]))}

    @app.post("/api/v1/tokens")
    async def create_token(
        req: CreateTokenRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tenant_id = str(ses["tenant_id"])
        if req.server_id and db.get_upstream_server_by_id(tenant_id, req.server_id) is None:
            raise HTTPException(status_code=404, detail="Target server_id not found in workspace.")
        plain, prefix, thash = generate_opaque_token("f44_tok")
        row = db.create_proxy_token(
            tenant_id=tenant_id,
            server_id=req.server_id,
            name=req.name.strip(),
            token_prefix=prefix,
            token_hash=thash,
            allowed_tools=req.allowed_tools,
            rate_limit_per_min=req.rate_limit_per_min,
        )
        return {
            "plaintext_token": plain,
            "token": {
                "id": row["id"],
                "name": row["name"],
                "token_prefix": row["token_prefix"],
                "server_id": row["server_id"],
                "allowed_tools": row["allowed_tools"],
                "rate_limit_per_min": row["rate_limit_per_min"],
            },
        }

    @app.delete("/api/v1/tokens/{token_id}")
    async def revoke_token(
        token_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        if not db.revoke_proxy_token(str(ses["tenant_id"]), token_id):
            raise HTTPException(status_code=404, detail="Active token not found.")
        return {"revoked": True, "token_id": token_id}

    # ========================================================================
    # Policies, Policy-as-Code GitOps & Dry-Run Simulator
    # ========================================================================

    def _check_rule(tool_pattern: Any, conditions: Any, label: str = "") -> None:
        try:
            validate_tool_pattern(str(tool_pattern))
            validate_arg_conditions(conditions)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"INVALID_POLICY: {label}{exc}") from exc

    @app.get("/api/v1/policies")
    async def list_policies(
        server_id: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"rules": db.list_policy_rules(str(ses["tenant_id"]), server_id=server_id)}

    @app.get("/api/v1/policies/export")
    async def export_policy_bundle(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        tid = str(ses["tenant_id"])
        rules = [
            {
                "priority": r["priority"],
                "name": r["name"],
                "tool_pattern": r["tool_pattern"],
                "arg_conditions": r["arg_conditions"],
                "action": r["action"],
                "timeout_seconds": r["timeout_seconds"],
                "enabled": r["enabled"],
            }
            for r in db.list_policy_rules(tid)
        ]
        budgets = [
            {
                "name": b["name"],
                "tool_pattern": b["tool_pattern"],
                "arg_path": b["arg_path"],
                "max_cumulative_value": b["max_cumulative_value"],
                "window_seconds": b["window_seconds"],
                "action": b["action"],
                "enabled": b["enabled"],
            }
            for b in db.list_budget_rules(tid)
        ]
        return {"version": "f44-policy-v1", "rules": rules, "budgets": budgets}

    @app.post("/api/v1/policies/import")
    async def import_policy_bundle(
        req: PolicyBundleImportRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tid = str(ses["tenant_id"])
        # Check everything first, so a bad bundle cannot delete the old rules and then fail half way.
        for n, r in enumerate(req.rules, start=1):
            _check_rule(r.get("tool_pattern", "*"), r.get("arg_conditions") or [], label=f"rule {n}: ")
            if str(r.get("action", "REQUIRE_APPROVAL")) not in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
                raise HTTPException(status_code=400, detail=f"INVALID_POLICY: rule {n}: unknown action.")
        for n, b in enumerate(req.budgets, start=1):
            _check_rule(b.get("tool_pattern", "*"), [], label=f"budget {n}: ")
            if str(b.get("action", "REQUIRE_APPROVAL")) not in ("DENY", "REQUIRE_APPROVAL"):
                raise HTTPException(status_code=400, detail=f"INVALID_POLICY: budget {n}: unknown action.")
        if req.replace_existing:
            for existing_r in db.list_policy_rules(tid):
                db.delete_policy_rule(tid, str(existing_r["id"]))
            for existing_b in db.list_budget_rules(tid):
                db.delete_budget_rule(tid, str(existing_b["id"]))

        imported_rules = 0
        for r in req.rules:
            db.create_policy_rule(
                tenant_id=tid,
                server_id=r.get("server_id"),
                priority=int(r.get("priority", 100)),
                name=str(r.get("name", "Imported Rule")),
                tool_pattern=str(r.get("tool_pattern", "*")),
                arg_conditions=list(r.get("arg_conditions") or []),
                action=str(r.get("action", "REQUIRE_APPROVAL")),
                timeout_seconds=int(r.get("timeout_seconds", 120)),
                enabled=bool(r.get("enabled", True)),
            )
            imported_rules += 1

        imported_budgets = 0
        for b in req.budgets:
            db.create_budget_rule(
                tenant_id=tid,
                server_id=b.get("server_id"),
                name=str(b.get("name", "Imported Budget")),
                tool_pattern=str(b.get("tool_pattern", "*")),
                arg_path=str(b.get("arg_path", "__count__")),
                max_cumulative_value=float(b.get("max_cumulative_value", 10)),
                window_seconds=int(b.get("window_seconds", 3600)),
                action=str(b.get("action", "REQUIRE_APPROVAL")),
                enabled=bool(b.get("enabled", True)),
            )
            imported_budgets += 1

        return {"status": "IMPORTED", "rules_imported": imported_rules, "budgets_imported": imported_budgets}

    @app.post("/api/v1/policies/simulate")
    async def simulate_policy(
        req: PolicySimulateRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        tid = str(ses["tenant_id"])
        rules = db.list_policy_rules(tid, server_id=req.server_id)
        decision = evaluate_policy(
            tool_name=req.tool_name,
            arguments=req.arguments,
            rules=rules,
        )
        matched_budgets = [
            b["name"]
            for b in db.list_budget_rules(tid, server_id=req.server_id)
            if b.get("enabled", True) and matches_tool_pattern(req.tool_name, str(b["tool_pattern"]))
        ]
        taint_escalated = (
            decision.action == "ALLOW"
            and req.simulated_taint_level in ("UNTRUSTED_DATA", "INJECTION_DETECTED")
            and not is_read_only_tool(req.tool_name)
        )
        effective_action = "REQUIRE_APPROVAL" if taint_escalated else decision.action
        return {
            "effective_action": effective_action,
            "policy_action": decision.action,
            "matched_rule": decision.rule_name,
            "reason": (
                f"Escalated by Lethal-Trifecta taint ({req.simulated_taint_level})"
                if taint_escalated
                else decision.reason
            ),
            "taint_escalated": taint_escalated,
            "matching_budget_rules": matched_budgets,
        }

    @app.post("/api/v1/policies")
    async def create_policy(
        req: CreatePolicyRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        _check_rule(req.tool_pattern, req.arg_conditions)
        rule = db.create_policy_rule(
            tenant_id=str(ses["tenant_id"]),
            server_id=req.server_id,
            priority=req.priority,
            name=req.name.strip(),
            tool_pattern=req.tool_pattern.strip(),
            arg_conditions=req.arg_conditions,
            action=req.action,
            timeout_seconds=req.timeout_seconds,
            enabled=req.enabled,
        )
        return {"rule": rule}

    @app.patch("/api/v1/policies/{rule_id}")
    async def update_policy(
        rule_id: str,
        req: UpdatePolicyRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        _check_rule(req.tool_pattern or "*", req.arg_conditions or [])
        updates = {k: v for k, v in req.model_dump().items() if v is not None}
        updated = db.update_policy_rule(str(ses["tenant_id"]), rule_id, updates)
        if updated is None:
            raise HTTPException(status_code=404, detail="Policy rule not found.")
        return {"rule": updated}

    @app.delete("/api/v1/policies/{rule_id}")
    async def delete_policy(
        rule_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        if not db.delete_policy_rule(str(ses["tenant_id"]), rule_id):
            raise HTTPException(status_code=404, detail="Policy rule not found.")
        return {"deleted": True, "rule_id": rule_id}

    # ========================================================================
    # Anti-Salami-Slicing Budgets & Lethal-Trifecta Session Taints
    # ========================================================================

    @app.get("/api/v1/budgets")
    async def list_budgets(
        server_id: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"budgets": db.list_budget_rules(str(ses["tenant_id"]), server_id=server_id)}

    @app.post("/api/v1/budgets")
    async def create_budget(
        req: CreateBudgetRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        _check_rule(req.tool_pattern, [])
        budget = db.create_budget_rule(
            tenant_id=str(ses["tenant_id"]),
            server_id=req.server_id,
            name=req.name.strip(),
            tool_pattern=req.tool_pattern.strip(),
            arg_path=req.arg_path.strip(),
            max_cumulative_value=req.max_cumulative_value,
            window_seconds=req.window_seconds,
            action=req.action,
            enabled=req.enabled,
        )
        return {"budget": budget}

    @app.delete("/api/v1/budgets/{budget_id}")
    async def delete_budget(
        budget_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        if not db.delete_budget_rule(str(ses["tenant_id"]), budget_id):
            raise HTTPException(status_code=404, detail="Budget rule not found.")
        return {"deleted": True, "budget_id": budget_id}

    @app.get("/api/v1/taints")
    async def list_taints(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"taints": db.list_session_taints(str(ses["tenant_id"]))}

    @app.delete("/api/v1/taints/{session_key:path}")
    async def clear_taint(
        session_key: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin", "approver"})
        cleared = db.clear_session_taint(str(ses["tenant_id"]), session_key)
        if not cleared:
            raise HTTPException(status_code=404, detail="Session taint record not found.")
        return {"cleared": True, "session_key": session_key}

    # ========================================================================
    # Notification Channels (Slack Bot / Slack Webhook / Signed Webhook)
    # ========================================================================

    @app.get("/api/v1/channels")
    async def list_channels(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        rows = db.list_notification_channels(str(ses["tenant_id"]))
        return {
            "channels": [
                {
                    "id": r["id"],
                    "channel_type": r["channel_type"],
                    "name": r["name"],
                    "enabled": bool(r["enabled"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        }

    @app.post("/api/v1/channels")
    async def create_channel(
        req: CreateChannelRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        tenant_id = str(ses["tenant_id"])

        if req.channel_type in ("slack_webhook", "webhook"):
            url_key = "webhook_url" if req.channel_type == "slack_webhook" else "url"
            raw_url = str(req.config.get(url_key) or "")
            allow_priv = allow_private_upstreams_override is True
            try:
                assert_safe_upstream_url(
                    raw_url,
                    allow_private=True if allow_priv else None,
                    check_dns=not allow_priv,
                )
            except SsrfBlockedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        enc = vault.encrypt_json(req.config, aad=tenant_id)
        ch = db.create_notification_channel(
            tenant_id=tenant_id,
            channel_type=req.channel_type,
            name=req.name.strip(),
            encrypted_config=enc,
            enabled=req.enabled,
        )
        return {
            "channel": {
                "id": ch["id"],
                "channel_type": ch["channel_type"],
                "name": ch["name"],
                "enabled": ch["enabled"],
                "created_at": ch["created_at"],
            }
        }

    @app.delete("/api/v1/channels/{channel_id}")
    async def delete_channel(
        channel_id: str,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin"})
        if not db.delete_notification_channel(str(ses["tenant_id"]), channel_id):
            raise HTTPException(status_code=404, detail="Channel not found.")
        return {"deleted": True, "channel_id": channel_id}

    # ========================================================================
    # Approvals & Emergency Kill Switch
    # ========================================================================

    @app.get("/api/v1/approvals")
    async def list_approvals(
        status: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"approvals": db.list_approval_requests(str(ses["tenant_id"]), status=status)}

    @app.post("/api/v1/approvals/{approval_id}/decide")
    async def decide_approval(
        approval_id: str,
        req: ApprovalDecisionRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        require_role(ses, {"owner", "admin", "approver"})
        updated = approvals.resolve(
            tenant_id=str(ses["tenant_id"]),
            approval_id=approval_id,
            decision=req.decision,
            decided_by=f"user:{ses['email']}",
            note=req.note,
        )
        if updated is None:
            raise HTTPException(
                status_code=409,
                detail="APPROVAL_NOT_PENDING: Request does not exist, already decided, or expired.",
            )
        return {"approval": updated}

    @app.get("/api/v1/kill-switch")
    async def get_kill_switch(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        tenant = db.get_tenant_by_id(str(ses["tenant_id"]))
        assert tenant is not None
        return {
            "kill_switch_active": bool(tenant["kill_switch_active"]),
            "reason": tenant.get("kill_switch_reason") or "",
            "killed_servers": db.list_killed_servers(str(ses["tenant_id"])),
        }

    @app.post("/api/v1/kill-switch")
    async def set_kill_switch(
        req: KillSwitchRequest,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        if req.server_id and db.get_upstream_server_by_id(str(ses["tenant_id"]), req.server_id) is None:
            raise HTTPException(status_code=404, detail="Server not found.")
        if req.active:
            require_role(ses, {"owner", "admin", "approver"})
            res = approvals.engage_kill_switch(
                tenant_id=str(ses["tenant_id"]),
                server_id=req.server_id,
                reason=req.reason or "Engaged via API",
                actor=f"user:{ses['email']}",
            )
        else:
            require_role(ses, {"owner", "admin"})
            res = approvals.disarm_kill_switch(tenant_id=str(ses["tenant_id"]), server_id=req.server_id)
        db.append_audit_log(
            vault=vault,
            tenant_id=str(ses["tenant_id"]),
            server_id=req.server_id or "",
            mcp_method="admin/kill_switch",
            decision="KILLED" if req.active else "ALLOW",
            reason=f"Kill switch {'ENGAGED' if req.active else 'DISARMED'} by {ses['email']}",
        )
        return res

    # ========================================================================
    # Tamper-Evident Audit Log
    # ========================================================================

    @app.get("/api/v1/audit")
    async def list_audit(
        limit: int = 100,
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return {"entries": db.list_audit_logs(str(ses["tenant_id"]), limit=limit)}

    @app.get("/api/v1/audit/verify")
    async def verify_audit(
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Dict[str, Any]:
        ses = resolve_session(db, authorization, f44_session)
        return db.verify_tenant_audit_chain(vault, str(ses["tenant_id"]))

    @app.get("/api/v1/audit/export")
    async def export_audit(
        format: str = Query(default="json", pattern="^(json|csv)$"),
        authorization: Optional[str] = Header(default=None),
        f44_session: Optional[str] = Cookie(default=None),
    ) -> Response:
        ses = resolve_session(db, authorization, f44_session)
        tenant_id = str(ses["tenant_id"])
        entries = db.list_all_audit_logs(tenant_id)
        verification = db.verify_tenant_audit_chain(vault, tenant_id)
        if format == "json":
            return JSONResponse(
                content={"tenant_slug": ses["tenant_slug"], "verification": verification, "entries": entries},
                headers={"Content-Disposition": 'attachment; filename="f44_audit_export.json"'},
            )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["seq", "created_at", "mcp_method", "tool_name", "decision", "reason", "args_sha256", "approval_id", "latency_ms", "prev_hash", "entry_hash"])
        for e in entries:
            # A leading ' stops spreadsheets from running a cell that an agent or server filled with a formula.
            e = {k: f"'{v}" if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for k, v in e.items()}
            writer.writerow([e["seq"], e["created_at"], e["mcp_method"], e["tool_name"], e["decision"], e["reason"], e["args_sha256"], e["approval_id"], e["latency_ms"], e["prev_hash"], e["entry_hash"]])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="f44_audit_export.csv"'},
        )

    # ========================================================================
    # Slack Interactive Buttons & `/f44-kill` Slash Command
    # ========================================================================

    def _slack_request_is_signed(tenant_id: str, request: Request, raw_body: bytes) -> bool:
        """True if the request is signed by any Slack app this workspace has connected."""
        for ch in db.list_notification_channels(tenant_id, enabled_only=True):
            if ch["channel_type"] not in ("slack_bot", "slack_webhook"):
                continue
            secret = str(vault.decrypt_json(str(ch["encrypted_config"]), aad=tenant_id).get("signing_secret") or "")
            if verify_slack_signature(
                signing_secret=secret,
                timestamp_header=request.headers.get("x-slack-request-timestamp"),
                signature_header=request.headers.get("x-slack-signature"),
                raw_body=raw_body,
            ):
                return True
        return False

    @app.post("/webhooks/slack/interactive")
    async def slack_interactive(request: Request) -> JSONResponse:
        raw_body = await request.body()

        parsed_form = parse_qs(raw_body.decode("utf-8"))
        payload_raw = (parsed_form.get("payload") or [""])[0]
        if not payload_raw:
            raise HTTPException(status_code=400, detail="Missing Slack payload.")
        try:
            payload = json.loads(payload_raw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid Slack JSON payload.") from exc

        actions = payload.get("actions") or []
        if not actions:
            return JSONResponse({"ok": True})
        action = actions[0]
        action_id = str(action.get("action_id") or "")
        approval_id = str(action.get("value") or "")
        slack_user = str((payload.get("user") or {}).get("username") or (payload.get("user") or {}).get("id") or "slack_user")

        apr = db.lookup_approval_tenant_for_slack(approval_id)
        if apr is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        tenant_id = str(apr["tenant_id"])
        if not _slack_request_is_signed(tenant_id, request, raw_body):
            raise HTTPException(status_code=401, detail="INVALID_SLACK_SIGNATURE.")

        decision_map = {
            "f44_approve": ("APPROVE", "Approved Once"),
            "f44_deny": ("DENY", "Denied"),
            "f44_deny_kill": ("DENY_KILL", "Denied & Kill Switch Engaged"),
        }
        if action_id not in decision_map:
            return JSONResponse({"ok": False, "text": f"Unknown action: {action_id}"})

        dec_key, label = decision_map[action_id]
        updated = approvals.resolve(
            tenant_id=tenant_id,
            approval_id=approval_id,
            decision=dec_key,
            decided_by=f"slack:{slack_user}",
            note="Resolved from Slack interactive button",
        )
        if updated is None:
            return JSONResponse(
                {"response_type": "ephemeral", "replace_original": False, "text": f"Approval `{approval_id}` is already decided or expired."}
            )
        return JSONResponse(
            {"replace_original": True, "blocks": build_resolved_slack_blocks(approval=updated, resolution_label=label, actor=f"slack:{slack_user}")}
        )

    @app.post("/webhooks/slack/command")
    async def slack_slash_command(request: Request, tenant: str = Query(...)) -> JSONResponse:
        raw_body = await request.body()
        t_row = db.get_tenant_by_slug(tenant)
        if t_row is None:
            raise HTTPException(status_code=404, detail="Workspace not found.")
        tenant_id = str(t_row["id"])
        if not _slack_request_is_signed(tenant_id, request, raw_body):
            raise HTTPException(status_code=401, detail="INVALID_SLACK_SIGNATURE.")

        form = parse_qs(raw_body.decode("utf-8"))
        text = (form.get("text") or [""])[0].strip().lower()
        slack_user = (form.get("user_name") or ["slack_user"])[0]
        if text in ("", "on", "engage", "stop"):
            res = approvals.engage_kill_switch(
                tenant_id=tenant_id,
                reason="Engaged via /f44-kill Slack command",
                actor=f"slack:{slack_user}",
            )
            return JSONResponse(
                {"response_type": "in_channel", "text": f"KILL SWITCH ENGAGED for `{tenant}` by `{slack_user}`. Aborted {len(res['aborted_pending_approvals'])} pending approval(s)."}
            )
        if text == "status":
            fresh = db.get_tenant_by_id(tenant_id) or t_row
            killed = ", ".join(f"`{srv['slug']}`" for srv in db.list_killed_servers(tenant_id)) or "none"
            return JSONResponse({"response_type": "ephemeral", "text": f"Kill switch status for `{tenant}`: workspace *{'ENGAGED' if fresh['kill_switch_active'] else 'DISARMED'}*. Servers locked individually: {killed}."})
        return JSONResponse({"response_type": "ephemeral", "text": "Usage: `/f44-kill` (engage) or `/f44-kill status`."})

    # ========================================================================
    # Transparent Drop-In MCP Reverse Proxy Routes
    # ========================================================================

    @app.post("/t/{tenant_slug}/s/{server_slug}/mcp")
    @app.post("/t/{tenant_slug}/s/{server_slug}")
    async def mcp_streamable_post(tenant_slug: str, server_slug: str, request: Request) -> Response:
        return await proxy.handle_streamable_post(request=request, tenant_slug=tenant_slug, server_slug=server_slug)

    @app.get("/t/{tenant_slug}/s/{server_slug}/mcp")
    async def mcp_streamable_get(tenant_slug: str, server_slug: str, request: Request) -> Response:
        return await proxy.handle_streamable_passthrough(request=request, method="GET", tenant_slug=tenant_slug, server_slug=server_slug)

    @app.delete("/t/{tenant_slug}/s/{server_slug}/mcp")
    async def mcp_streamable_delete(tenant_slug: str, server_slug: str, request: Request) -> Response:
        return await proxy.handle_streamable_passthrough(request=request, method="DELETE", tenant_slug=tenant_slug, server_slug=server_slug)

    @app.get("/t/{tenant_slug}/s/{server_slug}/sse")
    async def mcp_legacy_sse(tenant_slug: str, server_slug: str, request: Request) -> Response:
        return await proxy.handle_legacy_sse(request=request, tenant_slug=tenant_slug, server_slug=server_slug)

    @app.post("/t/{tenant_slug}/s/{server_slug}/messages")
    async def mcp_legacy_messages(tenant_slug: str, server_slug: str, request: Request) -> Response:
        return await proxy.handle_legacy_messages(request=request, tenant_slug=tenant_slug, server_slug=server_slug)

    # ========================================================================
    # Live demo on the homepage (one throwaway workspace per click)
    # ========================================================================

    @app.post("/api/v1/demo/trigger")
    async def demo_trigger(req: DemoCallRequest, request: Request) -> JSONResponse:
        _rl(request, "demo_trigger", limit=30, window=60.0)
        try:
            return JSONResponse(await demo.trigger(req.scenario))
        except DemoBusyError as exc:
            raise HTTPException(status_code=503, detail=f"DEMO_BUSY: {exc}") from exc

    @app.post("/api/v1/demo/decide")
    async def demo_decide(req: DemoDecideRequest, request: Request) -> JSONResponse:
        _rl(request, "demo_decide", limit=60, window=60.0)
        out = await demo.decide(req.approval_id, req.decision)
        if out is None:
            raise HTTPException(status_code=409, detail="DEMO_RUN_ENDED: Already decided or expired. Click the scenario again.")
        return JSONResponse(out)

    return app
