"""
Network, SSRF (with DNS-rebinding-proof PinnedIPTransport), header redaction,
and authoritative edge-IP rate-limiting guards.
"""

from __future__ import annotations

import base64
from collections import deque
import hashlib
import ipaddress
import os
import re
import socket
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx


BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
        "fd00:ec2::254",
    }
)

SENSITIVE_KEY_MARKERS = (
    "auth",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "private_key",
    "cookie",
    "credential",
    "bearer",
    "ssn",
    "card_number",
    "cvv",
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,46}[a-z0-9]$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MB for MCP payloads

SECURITY_HEADERS: Dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    # Browsers ignore this header over plain http, so it does not affect local self-hosting.
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)


def page_csp(html: str, *, analytics: bool = False) -> str:
    """
    CSP for one HTML page: its own inline <script> blocks are allowed by SHA-256 hash and nothing else
    is, so injected <script> tags and onclick= attributes do not run.

    `analytics` also allows the Cloudflare Web Analytics script. It is used on public pages only, when
    F44_CLOUDFLARE_ANALYTICS=1, and never on the dashboard.
    """
    hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
        for body in _INLINE_SCRIPT_RE.findall(html)
    ]
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    if analytics and os.environ.get("F44_CLOUDFLARE_ANALYTICS", "0").strip() == "1":
        hashes.append("https://static.cloudflareinsights.com")
        csp = csp.replace("connect-src 'self'", "connect-src 'self' https://cloudflareinsights.com")
    return csp.replace("script-src 'self'", " ".join(["script-src 'self'", *hashes]))


def public_base_url(request: Any) -> str:
    """
    Origin used in links sent to people (Slack, webhooks, Stripe return URLs, client configs).
    Set F44_PUBLIC_BASE_URL in production: otherwise it comes from the Host header, which whoever
    holds a proxy token can choose.
    """
    fixed = os.environ.get("F44_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if fixed:
        return fixed
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",", 1)[0].strip().lower()
    host = (request.headers.get("host") or request.url.netloc).strip()
    return f"{proto if proto in ('http', 'https') else 'https'}://{host}"


class SsrfBlockedError(ValueError):
    """Raised when an upstream URL violates SSRF egress policy."""


def allow_private_upstreams() -> bool:
    return os.environ.get("F44_ALLOW_PRIVATE_UPSTREAMS", "0").strip() == "1"


# IPv6 ranges that wrap an IPv4 address (NAT64, 6to4, Teredo) and so could reach a private one.
_EMBEDDED_IPV4_NETS = tuple(
    ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_multicast or any(ip_obj in net for net in _EMBEDDED_IPV4_NETS if net.version == ip_obj.version):
        return False
    return bool(ip_obj.is_global)


def assert_safe_upstream_url(
    raw_url: str,
    *,
    allow_private: Optional[bool] = None,
    check_dns: bool = True,
) -> Tuple[str, str, List[str]]:
    """
    Validates an upstream MCP/webhook URL against SSRF:
    - Requires http:// or https://
    - Rejects embedded userinfo credentials (user:pass@host)
    - Blocks cloud metadata, loopback, RFC1918, CGNAT, link-local, and IPv4-mapped IPv6
      unless `allow_private` / `F44_ALLOW_PRIVATE_UPSTREAMS=1` is explicitly enabled.
    """
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        raise SsrfBlockedError("SSRF_BLOCKED: Upstream URL is required.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SsrfBlockedError(
            f"SSRF_BLOCKED: Unsupported scheme '{scheme}'. Only http and https are allowed."
        )
    if parsed.username is not None or parsed.password is not None:
        raise SsrfBlockedError(
            "SSRF_BLOCKED: Embedded credentials in URLs are forbidden; store auth in encrypted headers."
        )
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfBlockedError("SSRF_BLOCKED: Missing hostname in upstream URL.")

    effective_allow_private = (
        bool(allow_private) if allow_private is not None else allow_private_upstreams()
    )

    if not effective_allow_private and hostname in BLOCKED_METADATA_HOSTS:
        raise SsrfBlockedError(
            f"SSRF_BLOCKED: Host '{hostname}' is a blocked cloud metadata endpoint."
        )

    port = parsed.port or (80 if scheme == "http" else 443)
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        if not check_dns:
            return cleaned, hostname, []
        try:
            addr_info = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
            resolved_ips = sorted(
                {str(item[4][0]) for item in addr_info if item and item[4]}
            )
        except Exception as exc:
            raise SsrfBlockedError(
                f"SSRF_BLOCKED: DNS resolution failed for '{hostname}': {exc}"
            ) from exc

    if not resolved_ips:
        raise SsrfBlockedError(
            f"SSRF_BLOCKED: Host '{hostname}' did not resolve to any IP."
        )

    if not effective_allow_private:
        for ip_str in resolved_ips:
            if not _is_public_ip(ip_str):
                raise SsrfBlockedError(
                    f"SSRF_BLOCKED: Refused non-public IP '{ip_str}' for host '{hostname}'."
                )

    return cleaned, hostname, resolved_ips


def build_pinned_request(
    request: httpx.Request,
    *,
    allow_private: Optional[bool] = None,
    check_dns: bool = True,
) -> httpx.Request:
    """
    Validates `request.url` via `assert_safe_upstream_url` and rewrites the request
    to connect directly to the validated literal IP address while preserving the
    original `Host` header and HTTPS `sni_hostname` extension.

    Eliminates DNS-rebinding TOCTOU between SSRF validation and TCP connect.
    """
    raw_url = str(request.url)
    _, hostname, resolved_ips = assert_safe_upstream_url(
        raw_url, allow_private=allow_private, check_dns=check_dns
    )
    if not resolved_ips:
        return request

    pinned_ip = resolved_ips[0]
    # Format IPv6 literals with brackets for URL host
    host_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    orig_host_header = request.url.host
    if request.url.port is not None:
        default_port = 443 if request.url.scheme == "https" else 80
        if request.url.port != default_port:
            orig_host_header = f"{orig_host_header}:{request.url.port}"

    pinned_url = request.url.copy_with(host=host_literal)
    new_headers = request.headers.copy()
    new_headers["host"] = orig_host_header

    new_extensions = dict(request.extensions)
    if request.url.scheme == "https":
        new_extensions["sni_hostname"] = hostname

    return httpx.Request(
        method=request.method,
        url=pinned_url,
        headers=new_headers,
        stream=request.stream,
        extensions=new_extensions,
    )


class PinnedIPTransport(httpx.AsyncBaseTransport):
    """
    Async HTTPX transport that resolves DNS once, enforces SSRF IP rules, and pins
    the outbound TCP/TLS socket directly to the validated IP (immune to DNS rebinding).
    """

    def __init__(
        self,
        inner: Optional[httpx.AsyncBaseTransport] = None,
        *,
        allow_private: Optional[bool] = None,
        check_dns: bool = True,
    ):
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._allow_private = allow_private
        self._check_dns = check_dns

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        pinned = build_pinned_request(
            request,
            allow_private=self._allow_private,
            check_dns=self._check_dns,
        )
        return await self._inner.handle_async_request(pinned)

    async def aclose(self) -> None:
        await self._inner.aclose()


def validate_slug(value: str, label: str = "slug") -> str:
    s = str(value or "").strip().lower()
    if not SLUG_RE.match(s):
        raise ValueError(
            f"Invalid {label} '{value}': use 3-48 lowercase letters, digits, or hyphens."
        )
    return s


def validate_email(email: str) -> str:
    raw = str(email or "").strip()
    if not raw or len(raw) > 254 or any(c in raw for c in ("\r", "\n", " ", "\t")):
        raise ValueError("Invalid email address.")
    if not EMAIL_RE.match(raw):
        raise ValueError("Invalid email format.")
    return raw.lower()


def redact_sensitive_data(obj: Any, max_string_len: int = 400) -> Any:
    """Recursively redacts secret-like fields before displaying arguments in Slack or audit logs."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if any(marker in lk for marker in SENSITIVE_KEY_MARKERS):
                out[str(k)] = "***REDACTED***"
            else:
                out[str(k)] = redact_sensitive_data(v, max_string_len=max_string_len)
        return out
    if isinstance(obj, list):
        items = [redact_sensitive_data(item, max_string_len=max_string_len) for item in obj[:50]]
        return items + [f"... [+{len(obj) - 50} more items]"] if len(obj) > 50 else items
    if isinstance(obj, str) and len(obj) > max_string_len:
        return obj[:max_string_len] + f"... [+{len(obj) - max_string_len} chars]"
    return obj


# https://www.cloudflare.com/ips-v4 and /ips-v6, read 2026-12-31.
_CLOUDFLARE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
        "2a06:98c0::/29", "2c0f:f248::/32",
    )
)


def _is_cloudflare(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in _CLOUDFLARE_NETS if net.version == ip_obj.version)


def extract_authoritative_client_ip(headers: Dict[str, str], peer_host: Optional[str]) -> str:
    """
    Client IP for rate limiting. Headers are only believed when the hop that sets them is known:
    - `Fly-Client-IP` only when running on Fly (the platform sets FLY_APP_NAME), where Fly's edge sets it.
    - `CF-Connecting-IP` only when the connection came from a Cloudflare address. The app is also
      reachable on its *.fly.dev name, where anyone could send that header themselves.
    `X-Forwarded-For` is never used.
    """
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    hop = peer_host or "unknown"
    if os.environ.get("FLY_APP_NAME") and lower.get("fly-client-ip"):
        hop = lower["fly-client-ip"]
    if lower.get("cf-connecting-ip") and _is_cloudflare(hop):
        return lower["cf-connecting-ip"]
    return hop


class SlidingWindowRateLimiter:
    """Thread-safe per-(key, bucket) sliding-window rate limiter with periodic pruning."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[Tuple[str, str], Deque[float]] = {}

    def check(
        self, key: str, bucket: str, limit: int, window_seconds: float = 60.0
    ) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - float(window_seconds)
        composite = (str(key or "unknown"), str(bucket))
        with self._lock:
            dq = self._hits.setdefault(composite, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            if len(self._hits) > 10000:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
            return True, 0


def add_security_headers(response_headers: Any) -> None:
    for header_name, header_val in SECURITY_HEADERS.items():
        if header_name not in response_headers:
            response_headers[header_name] = header_val
