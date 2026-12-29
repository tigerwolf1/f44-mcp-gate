"""
Network, SSRF (with DNS-rebinding-proof PinnedIPTransport), header redaction,
and authoritative edge-IP rate-limiting guards.
"""

from __future__ import annotations

from collections import deque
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
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


class SsrfBlockedError(ValueError):
    """Raised when an upstream URL violates SSRF egress policy."""


def allow_private_upstreams() -> bool:
    return os.environ.get("F44_ALLOW_PRIVATE_UPSTREAMS", "0").strip() == "1"


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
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
        return [redact_sensitive_data(item, max_string_len=max_string_len) for item in obj[:50]]
    if isinstance(obj, str) and len(obj) > max_string_len:
        return obj[:max_string_len] + f"... [+{len(obj) - max_string_len} chars]"
    return obj


def extract_authoritative_client_ip(headers: Dict[str, str], peer_host: Optional[str]) -> str:
    """
    Extracts client IP from unspoofable edge headers only (`CF-Connecting-IP` or `Fly-Client-IP`),
    falling back to direct TCP peer host. Never trusts leftmost client-controlled `X-Forwarded-For`.
    """
    lower = {k.lower(): v for k, v in headers.items()}
    cf_ip = (lower.get("cf-connecting-ip") or "").strip()
    if cf_ip:
        return cf_ip
    fly_ip = (lower.get("fly-client-ip") or "").strip()
    if fly_ip:
        return fly_ip
    return peer_host or "unknown"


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
