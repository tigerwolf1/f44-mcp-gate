"""
Cryptographic primitives for F-44 MCP Gate:
- AES-256-GCM authenticated encryption at rest for upstream credentials & Slack secrets
- scrypt password hashing with per-user 16-byte random salt
- Canonical JSON SHA-256 argument fingerprinting (binds approvals to exact tool args)
- Constant-time HMAC-SHA256 verification and per-tenant tamper-evident audit hash chaining
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization for cryptographic hashing."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_json_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def generate_opaque_token(prefix: str = "f44_tok") -> Tuple[str, str, str]:
    """
    Generates a high-entropy bearer token.
    Returns `(plaintext_token, display_prefix, sha256_hash)`.
    Plaintext is returned ONLY once at creation; only `sha256_hash` is persisted.
    """
    short_id = secrets.token_hex(4)
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{short_id}_{secret_part}"
    display_prefix = f"{prefix}_{short_id}_..."
    return plaintext, display_prefix, sha256_hex(plaintext)


def hash_password(password: str) -> str:
    """Hashes a password using stdlib scrypt with a fresh 16-byte random salt."""
    if not password or len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return (
        "scrypt$16384$8$1$"
        + base64.urlsafe_b64encode(salt).decode("ascii")
        + "$"
        + base64.urlsafe_b64encode(dk).decode("ascii")
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a password against a stored scrypt hash in constant time."""
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class SecretVault:
    """
    AES-256-GCM authenticated encryption vault for sensitive tenant secrets
    (upstream MCP auth headers, Slack bot tokens, Slack signing secrets, webhook secrets).
    """

    def __init__(self, master_key: Optional[bytes | str] = None):
        raw = master_key if master_key is not None else os.environ.get("F44_MASTER_KEY", "")
        if isinstance(raw, str):
            raw_bytes = raw.strip().encode("utf-8")
        else:
            raw_bytes = bytes(raw)
        if not raw_bytes:
            # Ephemeral per-process key for zero-config local dev/tests; production sets F44_MASTER_KEY
            raw_bytes = os.urandom(32)
        self._aes_key = hashlib.sha256(b"f44:aes256gcm:v3:" + raw_bytes).digest()
        self._hmac_key = hashlib.sha256(b"f44:audit_hmac:v3:" + raw_bytes).digest()
        self._aead = AESGCM(self._aes_key)

    @property
    def audit_hmac_key(self) -> bytes:
        return self._hmac_key

    def encrypt_json(self, payload: Dict[str, Any], aad: str = "") -> str:
        nonce = os.urandom(12)
        pt = canonical_json_bytes(payload)
        ct = self._aead.encrypt(nonce, pt, aad.encode("utf-8") if aad else None)
        return "v1:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def decrypt_json(self, blob: str, aad: str = "") -> Dict[str, Any]:
        if not blob:
            return {}
        if not blob.startswith("v1:"):
            raise ValueError("Unsupported encrypted secret envelope version.")
        raw = base64.urlsafe_b64decode(blob[3:].encode("ascii"))
        if len(raw) < 28:
            raise ValueError("Corrupted encrypted secret payload.")
        nonce, ct = raw[:12], raw[12:]
        pt = self._aead.decrypt(nonce, ct, aad.encode("utf-8") if aad else None)
        parsed = json.loads(pt.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Decrypted secret payload must be a JSON object.")
        return parsed

    def sign_audit_entry(self, entry_hash: str) -> str:
        return hmac.new(
            self._hmac_key, entry_hash.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_audit_signature(self, entry_hash: str, signature: str) -> bool:
        expected = self.sign_audit_entry(entry_hash)
        return hmac.compare_digest(expected, str(signature or ""))

    def compute_audit_hash(
        self,
        *,
        tenant_id: str,
        seq: int,
        created_at: str,
        server_id: str,
        proxy_token_id: str,
        mcp_method: str,
        tool_name: str,
        args_sha256: str,
        decision: str,
        reason: str,
        approval_id: str,
        prev_hash: str,
    ) -> Tuple[str, str]:
        """Computes `(entry_hash, hmac_signature)` for a per-tenant audit chain row."""
        body = {
            "tenant_id": tenant_id,
            "seq": int(seq),
            "created_at": created_at,
            "server_id": server_id,
            "proxy_token_id": proxy_token_id,
            "mcp_method": mcp_method,
            "tool_name": tool_name,
            "args_sha256": args_sha256,
            "decision": decision,
            "reason": reason,
            "approval_id": approval_id,
            "prev_hash": prev_hash,
        }
        entry_hash = canonical_json_sha256(body)
        sig = self.sign_audit_entry(entry_hash)
        return entry_hash, sig


def sign_outbound_webhook(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Generates Stripe-style `t=<ts>,v1=<hex>` HMAC-SHA256 webhook signature."""
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_outbound_webhook(
    secret: str,
    header: str,
    raw_body: bytes,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
) -> bool:
    """Verifies a `t=<ts>,v1=<hex>` webhook signature in constant time with replay window."""
    try:
        parts = dict(
            item.strip().split("=", 1) for item in header.split(",") if "=" in item
        )
        ts = int(parts["t"])
        sig = parts["v1"]
    except Exception:
        return False
    current = now if now is not None else time.time()
    if abs(current - ts) > tolerance_seconds:
        return False
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, sig)
