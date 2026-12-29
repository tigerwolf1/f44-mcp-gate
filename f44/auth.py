"""
Authentication, Session Management & Role-Based Access Control (RBAC).

Roles (least-privilege hierarchy):
- `viewer`   : Read-only access to servers, tokens (masked), policies, approvals, audit logs.
- `approver` : Viewer + can Approve/Deny/Kill pending requests and engage Kill Switch.
- `admin`    : Approver + manage servers, tokens, policies, channels, disarm Kill Switch, re-pin tools.
- `owner`    : Full workspace control including adding/managing team members.
"""

from __future__ import annotations

from typing import Optional, Set

from fastapi import Cookie, Header, HTTPException, Request

from .crypto import sha256_hex
from .db import Database


SESSION_COOKIE_NAME = "f44_session"

ALL_ROLES = frozenset({"owner", "admin", "approver", "viewer"})


def extract_session_token(
    authorization: Optional[str],
    cookie_token: Optional[str],
) -> Optional[str]:
    if authorization and authorization.startswith("Bearer "):
        candidate = authorization.removeprefix("Bearer ").strip()
        if candidate.startswith("f44_ses_"):
            return candidate
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()
    return None


def resolve_session(
    db: Database,
    authorization: Optional[str] = None,
    cookie_token: Optional[str] = None,
) -> dict:
    raw = extract_session_token(authorization, cookie_token)
    if not raw:
        raise HTTPException(
            status_code=401,
            detail="AUTHENTICATION_REQUIRED: Sign in at /app or pass Authorization: Bearer <session_token>.",
        )
    session = db.get_active_session_by_hash(sha256_hex(raw))
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="INVALID_OR_EXPIRED_SESSION: Please sign in again.",
        )
    return session


def require_role(session: dict, allowed_roles: Set[str] | frozenset[str]) -> None:
    role = str(session.get("role") or "")
    if role not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail=f"FORBIDDEN_ROLE: Role '{role}' does not have permission for this action (requires one of {sorted(allowed_roles)}).",
        )
