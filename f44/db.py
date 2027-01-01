"""
Multi-Tenant Database Layer for F-44 MCP Gate v3.1 (PostgreSQL + SQLite WAL).

- Uses real PostgreSQL (`psycopg` v3 + `psycopg_pool.ConnectionPool`) when `DATABASE_URL`
  starts with `postgres://` or `postgresql://`.
  * Zero process-global write lock on PostgreSQL (`_write_guard` is a no-op on PG).
  * Per-tenant `pg_advisory_xact_lock(hashtext(tenant_id))` inside `append_audit_log`
    so different tenants write concurrently while each tenant's hash chain stays linear.
  * Native `pg_notify` helper for instant cross-replica approval wakeup.
- Falls back cleanly to SQLite WAL (`sqlite:///...`) for zero-config local dev & tests.
- Enforces strict `tenant_id` scoping on every query, versioned idempotent schema
  migrations (zero `DROP TABLE`), atomic approval transitions, Rug-Pull tool schema
  pinning, Lethal-Trifecta session taint persistence, and Anti-Salami-Slicing budgets.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .crypto import SecretVault


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def translate_sql_for_postgres(sql: str) -> str:
    """
    Translates SQLite-style `?` parameter placeholders to psycopg `%s` placeholders,
    leaving `?` inside single-quoted SQL string literals untouched.
    """
    out: List[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and not in_single:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _schema_ddl_statements(dialect: str) -> List[str]:
    big_int = "BIGINT" if dialect == "postgresql" else "INTEGER"
    dbl = "DOUBLE PRECISION" if dialect == "postgresql" else "REAL"
    return [
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            plan_tier TEXT NOT NULL DEFAULT 'cloud_free',
            kill_switch_active INTEGER NOT NULL DEFAULT 0,
            kill_switch_reason TEXT NOT NULL DEFAULT '',
            kill_switch_updated_at {dbl} NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS memberships (
            tenant_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'approver', 'viewer')),
            created_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, user_id),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at {dbl} NOT NULL,
            revoked_at {dbl},
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS password_resets (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            requested_at {dbl} NOT NULL,
            expires_at {dbl} NOT NULL,
            used_at {dbl},
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS upstream_servers (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            transport TEXT NOT NULL DEFAULT 'streamable_http',
            upstream_url TEXT NOT NULL,
            encrypted_headers TEXT NOT NULL DEFAULT '',
            kill_switch_active INTEGER NOT NULL DEFAULT 0,
            default_action TEXT NOT NULL DEFAULT 'ALLOW',
            default_timeout_seconds INTEGER NOT NULL DEFAULT 120,
            pin_tool_schemas INTEGER NOT NULL DEFAULT 1,
            block_poisoned_tools INTEGER NOT NULL DEFAULT 1,
            dlp_redact_responses INTEGER NOT NULL DEFAULT 1,
            taint_tracking_enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            UNIQUE (tenant_id, slug),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS proxy_tokens (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            server_id TEXT,
            name TEXT NOT NULL,
            token_prefix TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            allowed_tools_json TEXT NOT NULL DEFAULT '[]',
            rate_limit_per_min INTEGER NOT NULL DEFAULT 120,
            revoked_at {dbl},
            last_used_at {dbl},
            created_at TEXT NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS policy_rules (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            server_id TEXT,
            priority INTEGER NOT NULL DEFAULT 100,
            name TEXT NOT NULL,
            tool_pattern TEXT NOT NULL,
            arg_conditions_json TEXT NOT NULL DEFAULT '[]',
            action TEXT NOT NULL CHECK (action IN ('ALLOW', 'DENY', 'REQUIRE_APPROVAL')),
            timeout_seconds INTEGER NOT NULL DEFAULT 120,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS notification_channels (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            channel_type TEXT NOT NULL CHECK (channel_type IN ('slack_bot', 'slack_webhook', 'webhook')),
            name TEXT NOT NULL,
            encrypted_config TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS pinned_tool_schemas (
            tenant_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            schema_sha256 TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('PINNED', 'DRIFTED', 'QUARANTINED')),
            findings_json TEXT NOT NULL DEFAULT '[]',
            last_seen_schema_json TEXT NOT NULL DEFAULT '{}',
            pinned_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, server_id, tool_name),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id),
            FOREIGN KEY (server_id) REFERENCES upstream_servers(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS approval_requests (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            proxy_token_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            arguments_redacted_json TEXT NOT NULL,
            args_sha256 TEXT NOT NULL,
            rule_id TEXT,
            rule_name TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'KILLED', 'CONSUMED')),
            slack_channel TEXT NOT NULL DEFAULT '',
            slack_ts TEXT NOT NULL DEFAULT '',
            decided_by TEXT NOT NULL DEFAULT '',
            decision_note TEXT NOT NULL DEFAULT '',
            expires_at {dbl} NOT NULL,
            created_at TEXT NOT NULL,
            decided_at {dbl},
            consumed_at {dbl},
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            seq {big_int} NOT NULL,
            server_id TEXT NOT NULL DEFAULT '',
            proxy_token_id TEXT NOT NULL DEFAULT '',
            mcp_method TEXT NOT NULL,
            tool_name TEXT NOT NULL DEFAULT '',
            args_sha256 TEXT NOT NULL DEFAULT '',
            decision TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            approval_id TEXT NOT NULL DEFAULT '',
            latency_ms {dbl} NOT NULL DEFAULT 0,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL,
            hmac_signature TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (tenant_id, seq),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS consumed_idempotency_keys (
            tenant_id TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            expires_at {dbl} NOT NULL,
            PRIMARY KEY (tenant_id, key_hash),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS session_taints (
            tenant_id TEXT NOT NULL,
            session_key TEXT NOT NULL,
            taint_level TEXT NOT NULL CHECK (taint_level IN ('CLEAN', 'UNTRUSTED_DATA', 'INJECTION_DETECTED')),
            sources_json TEXT NOT NULL DEFAULT '[]',
            updated_at {dbl} NOT NULL,
            PRIMARY KEY (tenant_id, session_key),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS budget_rules (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            server_id TEXT,
            name TEXT NOT NULL,
            tool_pattern TEXT NOT NULL,
            arg_path TEXT NOT NULL DEFAULT '__count__',
            max_cumulative_value {dbl} NOT NULL,
            window_seconds INTEGER NOT NULL DEFAULT 3600,
            action TEXT NOT NULL CHECK (action IN ('DENY', 'REQUIRE_APPROVAL')),
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS budget_ledger (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            server_id TEXT NOT NULL,
            proxy_token_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            arg_path TEXT NOT NULL,
            amount {dbl} NOT NULL,
            created_at_ts {dbl} NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_servers_tenant ON upstream_servers(tenant_id)",
        "CREATE INDEX IF NOT EXISTS idx_tokens_tenant ON proxy_tokens(tenant_id)",
        "CREATE INDEX IF NOT EXISTS idx_rules_tenant_prio ON policy_rules(tenant_id, priority)",
        "CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approval_requests(tenant_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_audit_tenant_seq ON audit_log(tenant_id, seq)",
        "CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_budget_ledger_lookup ON budget_ledger(tenant_id, proxy_token_id, arg_path, created_at_ts)",
        f"""
        CREATE TABLE IF NOT EXISTS tenant_billing (
            tenant_id TEXT PRIMARY KEY,
            stripe_customer_id TEXT NOT NULL DEFAULT '',
            stripe_subscription_id TEXT NOT NULL DEFAULT '',
            stripe_price_id TEXT NOT NULL DEFAULT '',
            subscription_status TEXT NOT NULL DEFAULT 'none',
            current_period_end {dbl},
            cancel_at_period_end INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS stripe_webhook_events (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT '',
            processed_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_tenant_billing_customer ON tenant_billing(stripe_customer_id)",
    ]


class Database:
    """
    Unified thread-safe multi-tenant repository supporting PostgreSQL (`psycopg` v3)
    and SQLite WAL with identical transactional semantics.
    """

    def __init__(self, database_url: Optional[str] = None):
        raw_url = (
            database_url
            if database_url is not None
            else os.environ.get("DATABASE_URL", "")
        ).strip()
        if not raw_url:
            default_path = Path(
                os.environ.get("F44_SQLITE_PATH", "./data/f44_v3.sqlite3")
            )
            raw_url = f"sqlite:///{default_path}"

        self.database_url = raw_url
        self._sqlite_audit_lock = threading.Lock()
        self._sqlite_write_lock = threading.Lock()

        if raw_url.startswith("postgresql://") or raw_url.startswith("postgres://"):
            self.backend_name = "postgresql"
            self.sqlite_path: Optional[Path] = None
            import psycopg  # type: ignore[import-not-found]
            from psycopg.rows import dict_row  # type: ignore[import-not-found]
            from psycopg_pool import ConnectionPool  # type: ignore[import-not-found]

            self._psycopg = psycopg
            self._dict_row = dict_row
            self._pg_pool = ConnectionPool(
                conninfo=raw_url,
                min_size=1,
                max_size=int(os.environ.get("F44_PG_POOL_MAX", "12")),
                kwargs={"row_factory": dict_row, "autocommit": False},
            )
        elif raw_url.startswith("sqlite:///"):
            self.backend_name = "sqlite"
            self._pg_pool = None
            db_file = raw_url.removeprefix("sqlite:///")
            self.sqlite_path = Path(db_file)
            self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            raise ValueError(
                f"Unsupported DATABASE_URL scheme: '{raw_url.split(':', 1)[0]}'. "
                "Use postgresql:// or sqlite:///."
            )

        self.migrate()

    def ping(self) -> None:
        with self._conn() as conn:
            self._fetchone(conn, "SELECT 1 AS x")

    def close(self) -> None:
        if self.backend_name == "postgresql" and self._pg_pool is not None:
            self._pg_pool.close()

    @contextmanager
    def _write_guard(self) -> Iterator[None]:
        """Serializes writes in-process ONLY on SQLite; PostgreSQL uses MVCC concurrency."""
        if self.backend_name == "sqlite":
            with self._sqlite_write_lock:
                yield
        else:
            yield

    @contextmanager
    def _conn(self) -> Iterator[Any]:
        if self.backend_name == "postgresql":
            with self._pg_pool.connection() as conn:
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        else:
            assert self.sqlite_path is not None
            conn = sqlite3.connect(
                str(self.sqlite_path), timeout=15.0, isolation_level=None
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            try:
                yield conn
            finally:
                conn.close()

    def _exec(self, conn: Any, sql: str, params: Tuple[Any, ...] = ()) -> Any:
        if self.backend_name == "postgresql":
            pg_sql = translate_sql_for_postgres(sql)
            cur = conn.cursor()
            cur.execute(pg_sql, params)
            return cur
        return conn.execute(sql, params)

    def _fetchone(self, conn: Any, sql: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        cur = self._exec(conn, sql, params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def _fetchall(self, conn: Any, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        cur = self._exec(conn, sql, params)
        return [dict(r) for r in cur.fetchall()]

    def migrate(self) -> None:
        stmts = _schema_ddl_statements(self.backend_name)
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    for stmt in stmts:
                        self._exec(conn, stmt)
                    # Backfill `taint_tracking_enabled` if upgrading an existing v3.0 SQLite/PG table
                    if self.backend_name == "sqlite":
                        cols = {
                            str(r["name"])
                            for r in self._fetchall(conn, "PRAGMA table_info(upstream_servers)")
                        }
                        if "taint_tracking_enabled" not in cols:
                            self._exec(
                                conn,
                                "ALTER TABLE upstream_servers ADD COLUMN taint_tracking_enabled INTEGER NOT NULL DEFAULT 1",
                            )
                    else:
                        self._exec(
                            conn,
                            "ALTER TABLE upstream_servers ADD COLUMN IF NOT EXISTS taint_tracking_enabled INTEGER NOT NULL DEFAULT 1",
                        )

                    for ver in (1, 2, 3):
                        existing = self._fetchone(
                            conn, "SELECT version FROM schema_migrations WHERE version = ?", (ver,)
                        )
                        if existing is None:
                            self._exec(
                                conn,
                                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                                (ver, utc_now_iso()),
                            )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def pg_notify(self, channel: str, payload: str) -> None:
        """Broadcasts a real PostgreSQL NOTIFY event for cross-replica wakeup (no-op on SQLite)."""
        if self.backend_name != "postgresql":
            return
        with self._conn() as conn:
            self._exec(conn, "SELECT pg_notify(?, ?)", (channel, payload))

    # ========================================================================
    # Tenants, Users, Memberships & Sessions
    # ========================================================================

    def create_tenant_with_owner(
        self,
        *,
        slug: str,
        name: str,
        email: str,
        password_hash: str,
        display_name: str,
        plan_tier: str = "cloud_free",
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        now_iso = utc_now_iso()
        tenant_id = _new_id("ten")
        user_id = _new_id("usr")
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    self._exec(
                        conn,
                        """
                        INSERT INTO tenants (id, slug, name, plan_tier, kill_switch_active, kill_switch_reason, kill_switch_updated_at, created_at)
                        VALUES (?, ?, ?, ?, 0, '', 0, ?)
                        """,
                        (tenant_id, slug, name, plan_tier, now_iso),
                    )
                    self._exec(
                        conn,
                        """
                        INSERT INTO users (id, email, password_hash, display_name, is_active, created_at)
                        VALUES (?, ?, ?, ?, 1, ?)
                        """,
                        (user_id, email, password_hash, display_name, now_iso),
                    )
                    self._exec(
                        conn,
                        """
                        INSERT INTO memberships (tenant_id, user_id, role, created_at)
                        VALUES (?, ?, 'owner', ?)
                        """,
                        (tenant_id, user_id, now_iso),
                    )
                    tenant = self._fetchone(conn, "SELECT * FROM tenants WHERE id = ?", (tenant_id,))
                    user = self._fetchone(conn, "SELECT * FROM users WHERE id = ?", (user_id,))
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    assert tenant is not None and user is not None
                    return tenant, user
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def get_tenant_by_id(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(conn, "SELECT * FROM tenants WHERE id = ?", (tenant_id,))

    def get_tenant_by_slug(self, slug: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(conn, "SELECT * FROM tenants WHERE slug = ?", (slug,))

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(conn, "SELECT * FROM users WHERE email = ?", (email,))

    def get_user_memberships(self, user_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchall(
                conn,
                """
                SELECT m.tenant_id, m.role, t.slug AS tenant_slug, t.name AS tenant_name,
                       t.plan_tier, t.kill_switch_active
                FROM memberships m
                JOIN tenants t ON t.id = m.tenant_id
                WHERE m.user_id = ?
                ORDER BY m.created_at ASC
                """,
                (user_id,),
            )

    def add_tenant_member(
        self,
        *,
        tenant_id: str,
        email: str,
        password_hash: str,
        display_name: str,
        role: str,
    ) -> Dict[str, Any]:
        if role not in ("owner", "admin", "approver", "viewer"):
            raise ValueError(f"Invalid role '{role}'.")
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing_user = self._fetchone(conn, "SELECT * FROM users WHERE email = ?", (email,))
                    if existing_user is None:
                        user_id = _new_id("usr")
                        self._exec(
                            conn,
                            """
                            INSERT INTO users (id, email, password_hash, display_name, is_active, created_at)
                            VALUES (?, ?, ?, ?, 1, ?)
                            """,
                            (user_id, email, password_hash, display_name, now_iso),
                        )
                    else:
                        user_id = str(existing_user["id"])
                    existing_mem = self._fetchone(
                        conn,
                        "SELECT * FROM memberships WHERE tenant_id = ? AND user_id = ?",
                        (tenant_id, user_id),
                    )
                    if existing_mem is None:
                        self._exec(
                            conn,
                            "INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
                            (tenant_id, user_id, role, now_iso),
                        )
                    else:
                        self._exec(
                            conn,
                            "UPDATE memberships SET role = ? WHERE tenant_id = ? AND user_id = ?",
                            (role, tenant_id, user_id),
                        )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return {
                        "user_id": user_id,
                        "tenant_id": tenant_id,
                        "email": email,
                        "display_name": display_name,
                        "role": role,
                    }
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def remove_tenant_member(self, tenant_id: str, user_id: str) -> None:
        """Removes the membership and ends that user's sessions in this workspace."""
        with self._write_guard():
            with self._conn() as conn:
                self._exec(conn, "DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?", (tenant_id, user_id))
                self._exec(conn, "DELETE FROM memberships WHERE tenant_id = ? AND user_id = ?", (tenant_id, user_id))

    def list_tenant_members(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchall(
                conn,
                """
                SELECT u.id AS user_id, u.email, u.display_name, m.role, m.created_at
                FROM memberships m
                JOIN users u ON u.id = m.user_id
                WHERE m.tenant_id = ?
                ORDER BY m.created_at ASC
                """,
                (tenant_id,),
            )

    def create_session(
        self, *, user_id: str, tenant_id: str, token_hash: str, ttl_seconds: int = 86400 * 7
    ) -> Dict[str, Any]:
        sid = _new_id("ses")
        expires_at = time.time() + ttl_seconds
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO sessions (id, user_id, tenant_id, token_hash, expires_at, revoked_at, created_at)
                    VALUES (?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (sid, user_id, tenant_id, token_hash, expires_at, now_iso),
                )
        return {"id": sid, "user_id": user_id, "tenant_id": tenant_id, "expires_at": expires_at}

    def get_active_session_by_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._conn() as conn:
            return self._fetchone(
                conn,
                """
                SELECT s.id AS session_id, s.user_id, s.tenant_id, s.expires_at,
                       u.email, u.display_name, u.is_active,
                       m.role,
                       t.slug AS tenant_slug, t.name AS tenant_name, t.plan_tier,
                       t.kill_switch_active, t.kill_switch_reason
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                JOIN tenants t ON t.id = s.tenant_id
                JOIN memberships m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id
                WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND u.is_active = 1
                """,
                (token_hash, now),
            )

    def revoke_session_by_hash(self, token_hash: str) -> None:
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                    (time.time(), token_hash),
                )

    def create_password_reset(
        self, user_id: str, token_hash: str, *, ttl_seconds: int = 1800, max_per_hour: int = 3
    ) -> bool:
        """Saves a reset link's hash. Returns False when this user already asked `max_per_hour` times in the last hour."""
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(conn, "DELETE FROM password_resets WHERE requested_at < ?", (now - 86400,))
                recent = self._fetchone(
                    conn,
                    "SELECT COUNT(*) AS n FROM password_resets WHERE user_id = ? AND requested_at > ?",
                    (user_id, now - 3600),
                )
                if recent is not None and int(recent["n"]) >= max_per_hour:
                    return False
                self._exec(
                    conn,
                    "INSERT INTO password_resets (token_hash, user_id, requested_at, expires_at) VALUES (?, ?, ?, ?)",
                    (token_hash, user_id, now, now + ttl_seconds),
                )
        return True

    def use_password_reset(self, token_hash: str, new_password_hash: str) -> Optional[Dict[str, Any]]:
        """
        Uses a reset link once: sets the password, cancels the user's other links and ends all their
        sessions. Returns the user, or None if the link is unknown, used or expired.
        """
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    claimed = self._exec(
                        conn,
                        "UPDATE password_resets SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
                        (now, token_hash, now),
                    ).rowcount
                    user = None
                    if claimed == 1:
                        user = self._fetchone(
                            conn,
                            """
                            SELECT u.* FROM users u JOIN password_resets p ON p.user_id = u.id
                            WHERE p.token_hash = ? AND u.is_active = 1
                            """,
                            (token_hash,),
                        )
                    if user is not None:
                        uid = str(user["id"])
                        self._exec(conn, "UPDATE users SET password_hash = ? WHERE id = ?", (new_password_hash, uid))
                        self._exec(conn, "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL", (now, uid))
                        self._exec(conn, "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now, uid))
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return user
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def purge_tenant(self, tenant_id: str) -> None:
        """Deletes one workspace, every row that belongs to it, and users left with no workspace."""
        tables = (
            "budget_ledger", "budget_rules", "session_taints", "consumed_idempotency_keys", "audit_log",
            "approval_requests", "pinned_tool_schemas", "notification_channels", "policy_rules",
            "proxy_tokens", "upstream_servers", "sessions", "tenant_billing",
        )
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    for table in tables:
                        self._exec(conn, f"DELETE FROM {table} WHERE tenant_id = ?", (tenant_id,))
                    members = self._fetchall(conn, "SELECT user_id FROM memberships WHERE tenant_id = ?", (tenant_id,))
                    self._exec(conn, "DELETE FROM memberships WHERE tenant_id = ?", (tenant_id,))
                    for m in members:
                        uid = str(m["user_id"])
                        if self._fetchone(conn, "SELECT 1 AS x FROM memberships WHERE user_id = ?", (uid,)) is None:
                            self._exec(conn, "DELETE FROM sessions WHERE user_id = ?", (uid,))
                            self._exec(conn, "DELETE FROM password_resets WHERE user_id = ?", (uid,))
                            self._exec(conn, "DELETE FROM users WHERE id = ?", (uid,))
                    self._exec(conn, "DELETE FROM tenants WHERE id = ?", (tenant_id,))
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    # ========================================================================
    # Kill Switch
    # ========================================================================

    def list_killed_servers(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchall(
                conn,
                "SELECT id, slug, name FROM upstream_servers WHERE tenant_id = ? AND kill_switch_active = 1 ORDER BY slug",
                (tenant_id,),
            )

    def set_kill_switch(
        self,
        *,
        tenant_id: str,
        active: bool,
        reason: str = "",
        server_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        flag = 1 if active else 0
        with self._write_guard():
            with self._conn() as conn:
                if server_id:
                    self._exec(
                        conn,
                        "UPDATE upstream_servers SET kill_switch_active = ? WHERE id = ? AND tenant_id = ?",
                        (flag, server_id, tenant_id),
                    )
                    srv = self._fetchone(
                        conn,
                        "SELECT id, slug, name, kill_switch_active FROM upstream_servers WHERE id = ? AND tenant_id = ?",
                        (server_id, tenant_id),
                    )
                    return {
                        "scope": "server",
                        "server_id": server_id,
                        "kill_switch_active": bool(srv["kill_switch_active"]) if srv else bool(active),
                        "reason": reason,
                        "updated_at": now,
                    }
                self._exec(
                    conn,
                    """
                    UPDATE tenants
                    SET kill_switch_active = ?, kill_switch_reason = ?, kill_switch_updated_at = ?
                    WHERE id = ?
                    """,
                    (flag, reason, now, tenant_id),
                )
                return {
                    "scope": "tenant",
                    "tenant_id": tenant_id,
                    "kill_switch_active": bool(active),
                    "reason": reason,
                    "updated_at": now,
                }

    # ========================================================================
    # Upstream MCP Servers & Pinned Tool Schemas (Rug-Pull Defense)
    # ========================================================================

    def create_upstream_server(
        self,
        *,
        tenant_id: str,
        slug: str,
        name: str,
        upstream_url: str,
        transport: str = "streamable_http",
        encrypted_headers: str = "",
        default_action: str = "ALLOW",
        default_timeout_seconds: int = 120,
        pin_tool_schemas: bool = True,
        block_poisoned_tools: bool = True,
        dlp_redact_responses: bool = True,
        taint_tracking_enabled: bool = True,
    ) -> Dict[str, Any]:
        sid = _new_id("srv")
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO upstream_servers (
                        id, tenant_id, slug, name, transport, upstream_url, encrypted_headers,
                        kill_switch_active, default_action, default_timeout_seconds,
                        pin_tool_schemas, block_poisoned_tools, dlp_redact_responses,
                        taint_tracking_enabled, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        tenant_id,
                        slug,
                        name,
                        transport,
                        upstream_url,
                        encrypted_headers,
                        default_action,
                        int(default_timeout_seconds),
                        1 if pin_tool_schemas else 0,
                        1 if block_poisoned_tools else 0,
                        1 if dlp_redact_responses else 0,
                        1 if taint_tracking_enabled else 0,
                        now_iso,
                    ),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM upstream_servers WHERE id = ? AND tenant_id = ?", (sid, tenant_id)
                )
                assert row is not None
                return row

    def list_upstream_servers(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchall(
                conn,
                "SELECT * FROM upstream_servers WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            )

    def get_upstream_server_by_id(self, tenant_id: str, server_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(
                conn,
                "SELECT * FROM upstream_servers WHERE id = ? AND tenant_id = ?",
                (server_id, tenant_id),
            )

    def get_upstream_server_by_slug(self, tenant_id: str, slug: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(
                conn,
                "SELECT * FROM upstream_servers WHERE tenant_id = ? AND slug = ?",
                (tenant_id, slug),
            )

    def delete_upstream_server(self, tenant_id: str, server_id: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    self._exec(
                        conn,
                        "DELETE FROM pinned_tool_schemas WHERE tenant_id = ? AND server_id = ?",
                        (tenant_id, server_id),
                    )
                    cur = self._exec(
                        conn,
                        "DELETE FROM upstream_servers WHERE tenant_id = ? AND id = ?",
                        (tenant_id, server_id),
                    )
                    deleted = cur.rowcount > 0
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return deleted
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def get_pinned_tool_schema(
        self, tenant_id: str, server_id: str, tool_name: str
    ) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            return self._fetchone(
                conn,
                """
                SELECT * FROM pinned_tool_schemas
                WHERE tenant_id = ? AND server_id = ? AND tool_name = ?
                """,
                (tenant_id, server_id, tool_name),
            )

    def list_pinned_tool_schemas(self, tenant_id: str, server_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = self._fetchall(
                conn,
                """
                SELECT * FROM pinned_tool_schemas
                WHERE tenant_id = ? AND server_id = ?
                ORDER BY tool_name ASC
                """,
                (tenant_id, server_id),
            )
            for r in rows:
                r["findings"] = json.loads(r.get("findings_json") or "[]")
            return rows

    def upsert_pinned_tool_schema(
        self,
        *,
        tenant_id: str,
        server_id: str,
        tool_name: str,
        schema_sha256: str,
        status: str,
        findings: List[str],
        last_seen_schema: Dict[str, Any],
        overwrite_hash: bool = False,
    ) -> Dict[str, Any]:
        now_iso = utc_now_iso()
        findings_json = json.dumps(findings)
        schema_json = json.dumps(last_seen_schema)
        with self._write_guard():
            with self._conn() as conn:
                existing = self._fetchone(
                    conn,
                    """
                    SELECT * FROM pinned_tool_schemas
                    WHERE tenant_id = ? AND server_id = ? AND tool_name = ?
                    """,
                    (tenant_id, server_id, tool_name),
                )
                if existing is None:
                    self._exec(
                        conn,
                        """
                        INSERT INTO pinned_tool_schemas (
                            tenant_id, server_id, tool_name, schema_sha256, status,
                            findings_json, last_seen_schema_json, pinned_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tenant_id,
                            server_id,
                            tool_name,
                            schema_sha256,
                            status,
                            findings_json,
                            schema_json,
                            now_iso,
                            now_iso,
                        ),
                    )
                elif overwrite_hash:
                    self._exec(
                        conn,
                        """
                        UPDATE pinned_tool_schemas
                        SET schema_sha256 = ?, status = ?, findings_json = ?,
                            last_seen_schema_json = ?, pinned_at = ?, updated_at = ?
                        WHERE tenant_id = ? AND server_id = ? AND tool_name = ?
                        """,
                        (
                            schema_sha256,
                            status,
                            findings_json,
                            schema_json,
                            now_iso,
                            now_iso,
                            tenant_id,
                            server_id,
                            tool_name,
                        ),
                    )
                else:
                    self._exec(
                        conn,
                        """
                        UPDATE pinned_tool_schemas
                        SET status = ?, findings_json = ?, last_seen_schema_json = ?, updated_at = ?
                        WHERE tenant_id = ? AND server_id = ? AND tool_name = ?
                        """,
                        (
                            status,
                            findings_json,
                            schema_json,
                            now_iso,
                            tenant_id,
                            server_id,
                            tool_name,
                        ),
                    )
                row = self._fetchone(
                    conn,
                    """
                    SELECT * FROM pinned_tool_schemas
                    WHERE tenant_id = ? AND server_id = ? AND tool_name = ?
                    """,
                    (tenant_id, server_id, tool_name),
                )
                assert row is not None
                row["findings"] = json.loads(row.get("findings_json") or "[]")
                return row

    # ========================================================================
    # Scoped Proxy Tokens
    # ========================================================================

    def create_proxy_token(
        self,
        *,
        tenant_id: str,
        server_id: Optional[str],
        name: str,
        token_prefix: str,
        token_hash: str,
        allowed_tools: Optional[List[str]] = None,
        rate_limit_per_min: int = 120,
    ) -> Dict[str, Any]:
        tid = _new_id("ptk")
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO proxy_tokens (
                        id, tenant_id, server_id, name, token_prefix, token_hash,
                        allowed_tools_json, rate_limit_per_min, revoked_at, last_used_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                    """,
                    (tid, tenant_id, server_id, name, token_prefix, token_hash, json.dumps(allowed_tools or []), int(rate_limit_per_min), now_iso),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM proxy_tokens WHERE id = ? AND tenant_id = ?", (tid, tenant_id)
                )
                assert row is not None
                row["allowed_tools"] = json.loads(row["allowed_tools_json"])
                return row

    def lookup_proxy_token_by_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                "SELECT * FROM proxy_tokens WHERE token_hash = ? AND revoked_at IS NULL",
                (token_hash,),
            )
            if row is not None:
                row["allowed_tools"] = json.loads(row.get("allowed_tools_json") or "[]")
            return row

    def touch_proxy_token(self, tenant_id: str, token_id: str) -> None:
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    "UPDATE proxy_tokens SET last_used_at = ? WHERE id = ? AND tenant_id = ?",
                    (time.time(), token_id, tenant_id),
                )

    def list_proxy_tokens(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = self._fetchall(
                conn,
                """
                SELECT id, tenant_id, server_id, name, token_prefix, allowed_tools_json,
                       rate_limit_per_min, revoked_at, last_used_at, created_at
                FROM proxy_tokens
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            )
            for r in rows:
                r["allowed_tools"] = json.loads(r.get("allowed_tools_json") or "[]")
            return rows

    def revoke_proxy_token(self, tenant_id: str, token_id: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    "UPDATE proxy_tokens SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL",
                    (time.time(), token_id, tenant_id),
                )
                return cur.rowcount > 0

    # ========================================================================
    # Policy Rules
    # ========================================================================

    def create_policy_rule(
        self,
        *,
        tenant_id: str,
        server_id: Optional[str],
        priority: int,
        name: str,
        tool_pattern: str,
        arg_conditions: List[Dict[str, Any]],
        action: str,
        timeout_seconds: int = 120,
        enabled: bool = True,
    ) -> Dict[str, Any]:
        rid = _new_id("pol")
        now_iso = utc_now_iso()
        act = action.upper()
        if act not in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            raise ValueError(f"Invalid policy action '{action}'.")
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO policy_rules (
                        id, tenant_id, server_id, priority, name, tool_pattern,
                        arg_conditions_json, action, timeout_seconds, enabled, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rid,
                        tenant_id,
                        server_id,
                        int(priority),
                        name,
                        tool_pattern,
                        json.dumps(arg_conditions or []),
                        act,
                        int(timeout_seconds),
                        1 if enabled else 0,
                        now_iso,
                    ),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM policy_rules WHERE id = ? AND tenant_id = ?", (rid, tenant_id)
                )
                assert row is not None
                row["arg_conditions"] = json.loads(row["arg_conditions_json"])
                row["enabled"] = bool(row["enabled"])
                return row

    def list_policy_rules(
        self, tenant_id: str, server_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if server_id:
                rows = self._fetchall(
                    conn,
                    """
                    SELECT * FROM policy_rules
                    WHERE tenant_id = ? AND (server_id IS NULL OR server_id = ?)
                    ORDER BY priority ASC, id ASC
                    """,
                    (tenant_id, server_id),
                )
            else:
                rows = self._fetchall(
                    conn,
                    "SELECT * FROM policy_rules WHERE tenant_id = ? ORDER BY priority ASC, id ASC",
                    (tenant_id,),
                )
            for r in rows:
                r["arg_conditions"] = json.loads(r.get("arg_conditions_json") or "[]")
                r["enabled"] = bool(r["enabled"])
            return rows

    def update_policy_rule(
        self, tenant_id: str, rule_id: str, updates: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        allowed_cols = {"priority", "name", "tool_pattern", "action", "timeout_seconds", "enabled", "arg_conditions_json"}
        sets: List[str] = []
        vals: List[Any] = []
        for k, v in updates.items():
            if k == "arg_conditions":
                sets.append("arg_conditions_json = ?")
                vals.append(json.dumps(v or []))
            elif k == "enabled":
                sets.append("enabled = ?")
                vals.append(1 if v else 0)
            elif k in allowed_cols:
                sets.append(f"{k} = ?")
                vals.append(v)
        if not sets:
            return None
        vals.extend([rule_id, tenant_id])
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    f"UPDATE policy_rules SET {', '.join(sets)} WHERE id = ? AND tenant_id = ?",
                    tuple(vals),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM policy_rules WHERE id = ? AND tenant_id = ?", (rule_id, tenant_id)
                )
                if row is not None:
                    row["arg_conditions"] = json.loads(row.get("arg_conditions_json") or "[]")
                    row["enabled"] = bool(row["enabled"])
                return row

    def delete_policy_rule(self, tenant_id: str, rule_id: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn, "DELETE FROM policy_rules WHERE id = ? AND tenant_id = ?", (rule_id, tenant_id)
                )
                return cur.rowcount > 0

    # ========================================================================
    # Lethal-Trifecta Session Taints
    # ========================================================================

    def set_session_taint(
        self,
        *,
        tenant_id: str,
        session_key: str,
        taint_level: str,
        source: str,
    ) -> Dict[str, Any]:
        """
        Monotonically escalates session taint (`CLEAN < UNTRUSTED_DATA < INJECTION_DETECTED`)
        and records the source tool/reason that tainted the session.
        """
        order = {"CLEAN": 0, "UNTRUSTED_DATA": 1, "INJECTION_DETECTED": 2}
        if taint_level not in order:
            raise ValueError(f"Invalid taint_level '{taint_level}'.")
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                existing = self._fetchone(
                    conn,
                    "SELECT * FROM session_taints WHERE tenant_id = ? AND session_key = ?",
                    (tenant_id, session_key),
                )
                if existing is None:
                    sources = [source] if source else []
                    self._exec(
                        conn,
                        """
                        INSERT INTO session_taints (tenant_id, session_key, taint_level, sources_json, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (tenant_id, session_key, taint_level, json.dumps(sources), now),
                    )
                    return {
                        "tenant_id": tenant_id,
                        "session_key": session_key,
                        "taint_level": taint_level,
                        "sources": sources,
                        "updated_at": now,
                    }
                cur_level = str(existing["taint_level"])
                new_level = (
                    taint_level if order[taint_level] > order.get(cur_level, 0) else cur_level
                )
                sources = json.loads(existing.get("sources_json") or "[]")
                if source and source not in sources:
                    sources.append(source)
                    sources = sources[-20:]
                self._exec(
                    conn,
                    """
                    UPDATE session_taints
                    SET taint_level = ?, sources_json = ?, updated_at = ?
                    WHERE tenant_id = ? AND session_key = ?
                    """,
                    (new_level, json.dumps(sources), now, tenant_id, session_key),
                )
                return {
                    "tenant_id": tenant_id,
                    "session_key": session_key,
                    "taint_level": new_level,
                    "sources": sources,
                    "updated_at": now,
                }

    def get_session_taint(self, tenant_id: str, session_key: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                "SELECT * FROM session_taints WHERE tenant_id = ? AND session_key = ?",
                (tenant_id, session_key),
            )
        if row is None:
            return {
                "tenant_id": tenant_id,
                "session_key": session_key,
                "taint_level": "CLEAN",
                "sources": [],
                "updated_at": 0,
            }
        row["sources"] = json.loads(row.get("sources_json") or "[]")
        return row

    def list_session_taints(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = self._fetchall(
                conn,
                "SELECT * FROM session_taints WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 200",
                (tenant_id,),
            )
            for r in rows:
                r["sources"] = json.loads(r.get("sources_json") or "[]")
            return rows

    def clear_session_taint(self, tenant_id: str, session_key: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    "DELETE FROM session_taints WHERE tenant_id = ? AND session_key = ?",
                    (tenant_id, session_key),
                )
                return cur.rowcount > 0

    # ========================================================================
    # Anti-Salami-Slicing Cumulative Argument Budgets
    # ========================================================================

    def create_budget_rule(
        self,
        *,
        tenant_id: str,
        server_id: Optional[str],
        name: str,
        tool_pattern: str,
        arg_path: str = "__count__",
        max_cumulative_value: float,
        window_seconds: int = 3600,
        action: str = "REQUIRE_APPROVAL",
        enabled: bool = True,
    ) -> Dict[str, Any]:
        bid = _new_id("bgt")
        act = action.upper()
        if act not in ("DENY", "REQUIRE_APPROVAL"):
            raise ValueError(f"Invalid budget action '{action}'.")
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO budget_rules (
                        id, tenant_id, server_id, name, tool_pattern, arg_path,
                        max_cumulative_value, window_seconds, action, enabled, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        bid,
                        tenant_id,
                        server_id,
                        name,
                        tool_pattern,
                        arg_path or "__count__",
                        float(max_cumulative_value),
                        int(window_seconds),
                        act,
                        1 if enabled else 0,
                        now_iso,
                    ),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM budget_rules WHERE id = ? AND tenant_id = ?", (bid, tenant_id)
                )
                assert row is not None
                row["enabled"] = bool(row["enabled"])
                return row

    def list_budget_rules(
        self, tenant_id: str, server_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if server_id:
                rows = self._fetchall(
                    conn,
                    """
                    SELECT * FROM budget_rules
                    WHERE tenant_id = ? AND (server_id IS NULL OR server_id = ?)
                    ORDER BY created_at ASC
                    """,
                    (tenant_id, server_id),
                )
            else:
                rows = self._fetchall(
                    conn,
                    "SELECT * FROM budget_rules WHERE tenant_id = ? ORDER BY created_at ASC",
                    (tenant_id,),
                )
            for r in rows:
                r["enabled"] = bool(r["enabled"])
            return rows

    def delete_budget_rule(self, tenant_id: str, rule_id: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn, "DELETE FROM budget_rules WHERE id = ? AND tenant_id = ?", (rule_id, tenant_id)
                )
                return cur.rowcount > 0

    def get_cumulative_budget_usage(
        self,
        *,
        tenant_id: str,
        proxy_token_id: str,
        tool_name: str,
        arg_path: str,
        window_seconds: int,
    ) -> float:
        cutoff = time.time() - float(window_seconds)
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                """
                SELECT COALESCE(SUM(amount), 0) AS total
                FROM budget_ledger
                WHERE tenant_id = ? AND proxy_token_id = ? AND tool_name = ?
                  AND arg_path = ? AND created_at_ts >= ?
                """,
                (tenant_id, proxy_token_id, tool_name, arg_path, cutoff),
            )
            return float(row["total"]) if row and row["total"] is not None else 0.0

    def record_budget_usage(
        self,
        *,
        tenant_id: str,
        server_id: str,
        proxy_token_id: str,
        tool_name: str,
        arg_path: str,
        amount: float,
    ) -> None:
        lid = _new_id("blg")
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO budget_ledger (id, tenant_id, server_id, proxy_token_id, tool_name, arg_path, amount, created_at_ts)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (lid, tenant_id, server_id, proxy_token_id, tool_name, arg_path, float(amount), time.time()),
                )

    def reserve_budget_if_within_limit(
        self,
        *,
        tenant_id: str,
        server_id: str,
        proxy_token_id: str,
        tool_name: str,
        arg_path: str,
        amount: float,
        max_cumulative_value: float,
        window_seconds: int,
    ) -> Tuple[bool, Optional[str], float]:
        """
        Atomically checks sliding-window cumulative usage and reserves `amount`
        inside the same transaction to eliminate concurrent salami-slicing races.

        Returns `(allowed, reservation_ledger_id_or_None, used_after_or_before)`.
        """
        now = time.time()
        cutoff = now - float(window_seconds)
        lid = _new_id("blg")
        lock_key = f"{tenant_id}:{proxy_token_id}:{tool_name}:{arg_path}"
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                else:
                    self._exec(conn, "SELECT pg_advisory_xact_lock(hashtext(?))", (lock_key,))
                try:
                    row = self._fetchone(
                        conn,
                        """
                        SELECT COALESCE(SUM(amount), 0) AS total
                        FROM budget_ledger
                        WHERE tenant_id = ? AND proxy_token_id = ? AND tool_name = ?
                          AND arg_path = ? AND created_at_ts >= ?
                        """,
                        (tenant_id, proxy_token_id, tool_name, arg_path, cutoff),
                    )
                    used = float(row["total"]) if row and row["total"] is not None else 0.0
                    if used + float(amount) > float(max_cumulative_value):
                        if self.backend_name == "sqlite":
                            conn.execute("COMMIT;")
                        return False, None, used
                    self._exec(
                        conn,
                        """
                        INSERT INTO budget_ledger (id, tenant_id, server_id, proxy_token_id, tool_name, arg_path, amount, created_at_ts)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (lid, tenant_id, server_id, proxy_token_id, tool_name, arg_path, float(amount), now),
                    )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return True, lid, used + float(amount)
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def release_budget_reservation(self, tenant_id: str, ledger_id: str) -> None:
        """Releases a previously reserved budget ledger row if the tool call was denied or failed."""
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    "DELETE FROM budget_ledger WHERE id = ? AND tenant_id = ?",
                    (ledger_id, tenant_id),
                )

    # ========================================================================
    # Notification Channels (Slack Bot, Slack Webhook, Signed Webhook)
    # ========================================================================

    def create_notification_channel(
        self,
        *,
        tenant_id: str,
        channel_type: str,
        name: str,
        encrypted_config: str,
        enabled: bool = True,
    ) -> Dict[str, Any]:
        cid = _new_id("chn")
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO notification_channels (id, tenant_id, channel_type, name, encrypted_config, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (cid, tenant_id, channel_type, name, encrypted_config, 1 if enabled else 0, now_iso),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM notification_channels WHERE id = ? AND tenant_id = ?", (cid, tenant_id)
                )
                assert row is not None
                row["enabled"] = bool(row["enabled"])
                return row

    def list_notification_channels(
        self, tenant_id: str, enabled_only: bool = False
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if enabled_only:
                rows = self._fetchall(
                    conn,
                    "SELECT * FROM notification_channels WHERE tenant_id = ? AND enabled = 1 ORDER BY created_at DESC",
                    (tenant_id,),
                )
            else:
                rows = self._fetchall(
                    conn,
                    "SELECT * FROM notification_channels WHERE tenant_id = ? ORDER BY created_at DESC",
                    (tenant_id,),
                )
            for r in rows:
                r["enabled"] = bool(r["enabled"])
            return rows

    def delete_notification_channel(self, tenant_id: str, channel_id: str) -> bool:
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    "DELETE FROM notification_channels WHERE id = ? AND tenant_id = ?",
                    (channel_id, tenant_id),
                )
                return cur.rowcount > 0

    # ========================================================================
    # Approval Requests (Atomic Single-Use Transitions)
    # ========================================================================

    def create_approval_request(
        self,
        *,
        tenant_id: str,
        server_id: str,
        proxy_token_id: str,
        tool_name: str,
        arguments_redacted: Dict[str, Any],
        args_sha256: str,
        rule_id: Optional[str],
        rule_name: str,
        timeout_seconds: int,
    ) -> Dict[str, Any]:
        aid = _new_id("apr")
        now_iso = utc_now_iso()
        expires_at = time.time() + max(1, int(timeout_seconds))
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    """
                    INSERT INTO approval_requests (
                        id, tenant_id, server_id, proxy_token_id, tool_name,
                        arguments_redacted_json, args_sha256, rule_id, rule_name,
                        status, slack_channel, slack_ts, decided_by, decision_note,
                        expires_at, created_at, decided_at, consumed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', '', '', '', '', ?, ?, NULL, NULL)
                    """,
                    (
                        aid,
                        tenant_id,
                        server_id,
                        proxy_token_id,
                        tool_name,
                        json.dumps(arguments_redacted),
                        args_sha256,
                        rule_id,
                        rule_name,
                        expires_at,
                        now_iso,
                    ),
                )
                row = self._fetchone(
                    conn, "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?", (aid, tenant_id)
                )
                assert row is not None
                row["arguments_redacted"] = json.loads(row["arguments_redacted_json"])
                return row

    def get_approval_request(self, tenant_id: str, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?",
                (approval_id, tenant_id),
            )
            if row is not None:
                row["arguments_redacted"] = json.loads(row.get("arguments_redacted_json") or "{}")
            return row

    def lookup_approval_tenant_for_slack(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = self._fetchone(conn, "SELECT * FROM approval_requests WHERE id = ?", (approval_id,))
            if row is not None:
                row["arguments_redacted"] = json.loads(row.get("arguments_redacted_json") or "{}")
            return row

    def list_approval_requests(
        self, tenant_id: str, status: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._conn() as conn:
            if status:
                rows = self._fetchall(
                    conn,
                    """
                    SELECT * FROM approval_requests
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, status.upper(), safe_limit),
                )
            else:
                rows = self._fetchall(
                    conn,
                    """
                    SELECT * FROM approval_requests
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, safe_limit),
                )
            for r in rows:
                r["arguments_redacted"] = json.loads(r.get("arguments_redacted_json") or "{}")
            return rows

    def set_approval_slack_message(
        self, tenant_id: str, approval_id: str, slack_channel: str, slack_ts: str
    ) -> None:
        with self._write_guard():
            with self._conn() as conn:
                self._exec(
                    conn,
                    "UPDATE approval_requests SET slack_channel = ?, slack_ts = ? WHERE id = ? AND tenant_id = ?",
                    (slack_channel, slack_ts, approval_id, tenant_id),
                )

    def decide_approval(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        new_status: str,
        decided_by: str,
        note: str = "",
    ) -> Optional[Dict[str, Any]]:
        if new_status not in ("APPROVED", "DENIED", "KILLED"):
            raise ValueError(f"Invalid decision status '{new_status}'.")
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    """
                    UPDATE approval_requests
                    SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
                    WHERE id = ? AND tenant_id = ? AND status = 'PENDING' AND expires_at > ?
                    """,
                    (new_status, decided_by, note, now, approval_id, tenant_id, now),
                )
                if cur.rowcount == 0:
                    return None
                row = self._fetchone(
                    conn,
                    "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?",
                    (approval_id, tenant_id),
                )
                if row is not None:
                    row["arguments_redacted"] = json.loads(row.get("arguments_redacted_json") or "{}")
                return row

    def expire_pending_approval(
        self, tenant_id: str, approval_id: str, decided_by: str = "system:timeout"
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    """
                    UPDATE approval_requests
                    SET status = 'EXPIRED', decided_by = ?, decided_at = ?
                    WHERE id = ? AND tenant_id = ? AND status = 'PENDING'
                    """,
                    (decided_by, now, approval_id, tenant_id),
                )
                if cur.rowcount == 0:
                    return None
                row = self._fetchone(
                    conn,
                    "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?",
                    (approval_id, tenant_id),
                )
                if row is not None:
                    row["arguments_redacted"] = json.loads(row.get("arguments_redacted_json") or "{}")
                return row

    def consume_approved_request(
        self, tenant_id: str, approval_id: str, expected_args_sha256: str
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                cur = self._exec(
                    conn,
                    """
                    UPDATE approval_requests
                    SET status = 'CONSUMED', consumed_at = ?
                    WHERE id = ? AND tenant_id = ? AND status = 'APPROVED'
                      AND args_sha256 = ? AND consumed_at IS NULL
                    """,
                    (now, approval_id, tenant_id, expected_args_sha256),
                )
                if cur.rowcount == 0:
                    return None
                row = self._fetchone(
                    conn,
                    "SELECT * FROM approval_requests WHERE id = ? AND tenant_id = ?",
                    (approval_id, tenant_id),
                )
                if row is not None:
                    row["arguments_redacted"] = json.loads(row.get("arguments_redacted_json") or "{}")
                return row

    def kill_pending_approvals(
        self, tenant_id: str, server_id: Optional[str] = None, decided_by: str = "kill_switch"
    ) -> List[str]:
        now = time.time()
        with self._write_guard():
            with self._conn() as conn:
                if server_id:
                    rows = self._fetchall(
                        conn,
                        "SELECT id FROM approval_requests WHERE tenant_id = ? AND server_id = ? AND status = 'PENDING'",
                        (tenant_id, server_id),
                    )
                    self._exec(
                        conn,
                        """
                        UPDATE approval_requests
                        SET status = 'KILLED', decided_by = ?, decision_note = 'Kill switch engaged', decided_at = ?
                        WHERE tenant_id = ? AND server_id = ? AND status = 'PENDING'
                        """,
                        (decided_by, now, tenant_id, server_id),
                    )
                else:
                    rows = self._fetchall(
                        conn,
                        "SELECT id FROM approval_requests WHERE tenant_id = ? AND status = 'PENDING'",
                        (tenant_id,),
                    )
                    self._exec(
                        conn,
                        """
                        UPDATE approval_requests
                        SET status = 'KILLED', decided_by = ?, decision_note = 'Kill switch engaged', decided_at = ?
                        WHERE tenant_id = ? AND status = 'PENDING'
                        """,
                        (decided_by, now, tenant_id),
                    )
                return [str(r["id"]) for r in rows]

    # ========================================================================
    # Idempotency Replay Guard
    # ========================================================================

    def consume_idempotency_key(
        self, tenant_id: str, key_hash: str, ttl_seconds: int = 3600
    ) -> bool:
        now = time.time()
        expires_at = now + ttl_seconds
        with self._write_guard():
            with self._conn() as conn:
                existing = self._fetchone(
                    conn,
                    "SELECT expires_at FROM consumed_idempotency_keys WHERE tenant_id = ? AND key_hash = ?",
                    (tenant_id, key_hash),
                )
                if existing is not None:
                    if float(existing["expires_at"]) > now:
                        return False
                    self._exec(
                        conn,
                        "UPDATE consumed_idempotency_keys SET expires_at = ? WHERE tenant_id = ? AND key_hash = ?",
                        (expires_at, tenant_id, key_hash),
                    )
                    return True
                self._exec(
                    conn,
                    "INSERT INTO consumed_idempotency_keys (tenant_id, key_hash, expires_at) VALUES (?, ?, ?)",
                    (tenant_id, key_hash, expires_at),
                )
                return True

    # ========================================================================
    # Per-Tenant Tamper-Evident Hash-Chained Audit Log
    # ========================================================================

    def append_audit_log(
        self,
        *,
        vault: SecretVault,
        tenant_id: str,
        server_id: str = "",
        proxy_token_id: str = "",
        mcp_method: str,
        tool_name: str = "",
        args_sha256: str = "",
        decision: str,
        reason: str = "",
        approval_id: str = "",
        latency_ms: float = 0.0,
    ) -> Dict[str, Any]:
        aid = _new_id("aud")
        created_at = utc_now_iso()

        @contextmanager
        def _audit_scope() -> Iterator[None]:
            if self.backend_name == "sqlite":
                with self._sqlite_audit_lock:
                    with self._sqlite_write_lock:
                        yield
            else:
                yield

        with _audit_scope():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                else:
                    # Per-tenant advisory transaction lock: parallel across tenants, strictly linear per tenant!
                    self._exec(conn, "SELECT pg_advisory_xact_lock(hashtext(?))", (tenant_id,))
                try:
                    prev = self._fetchone(
                        conn,
                        """
                        SELECT seq, entry_hash FROM audit_log
                        WHERE tenant_id = ?
                        ORDER BY seq DESC LIMIT 1
                        """,
                        (tenant_id,),
                    )
                    seq = int(prev["seq"]) + 1 if prev else 1
                    prev_hash = str(prev["entry_hash"]) if prev else "GENESIS"
                    entry_hash, hmac_sig = vault.compute_audit_hash(
                        tenant_id=tenant_id,
                        seq=seq,
                        created_at=created_at,
                        server_id=server_id,
                        proxy_token_id=proxy_token_id,
                        mcp_method=mcp_method,
                        tool_name=tool_name,
                        args_sha256=args_sha256,
                        decision=decision,
                        reason=reason,
                        approval_id=approval_id,
                        prev_hash=prev_hash,
                    )
                    self._exec(
                        conn,
                        """
                        INSERT INTO audit_log (
                            id, tenant_id, seq, server_id, proxy_token_id, mcp_method,
                            tool_name, args_sha256, decision, reason, approval_id,
                            latency_ms, prev_hash, entry_hash, hmac_signature, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            aid,
                            tenant_id,
                            seq,
                            server_id,
                            proxy_token_id,
                            mcp_method,
                            tool_name,
                            args_sha256,
                            decision,
                            reason,
                            approval_id,
                            round(float(latency_ms), 2),
                            prev_hash,
                            entry_hash,
                            hmac_sig,
                            created_at,
                        ),
                    )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return {
                        "id": aid,
                        "tenant_id": tenant_id,
                        "seq": seq,
                        "server_id": server_id,
                        "mcp_method": mcp_method,
                        "tool_name": tool_name,
                        "args_sha256": args_sha256,
                        "decision": decision,
                        "reason": reason,
                        "approval_id": approval_id,
                        "latency_ms": round(float(latency_ms), 2),
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "hmac_signature": hmac_sig,
                        "created_at": created_at,
                    }
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise

    def list_audit_logs(self, tenant_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._conn() as conn:
            return self._fetchall(
                conn,
                "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                (tenant_id, safe_limit),
            )

    def list_all_audit_logs(self, tenant_id: str) -> List[Dict[str, Any]]:
        """The whole chain, oldest first (exports must not be cut off)."""
        with self._conn() as conn:
            return self._fetchall(
                conn, "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq ASC", (tenant_id,)
            )

    def verify_tenant_audit_chain(self, vault: SecretVault, tenant_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            rows = self._fetchall(
                conn,
                "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq ASC",
                (tenant_id,),
            )
        expected_prev = "GENESIS"
        expected_seq = 1
        head_hash = "GENESIS"
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return {
                    "valid": False,
                    "checked_entries": expected_seq - 1,
                    "head_hash": head_hash,
                    "failed_seq": seq,
                    "failure_reason": f"SEQUENCE_GAP_EXPECTED_{expected_seq}_GOT_{seq}",
                }
            if str(row["prev_hash"]) != expected_prev:
                return {
                    "valid": False,
                    "checked_entries": expected_seq - 1,
                    "head_hash": head_hash,
                    "failed_seq": seq,
                    "failure_reason": "PREV_HASH_MISMATCH",
                }
            recomputed_hash, _ = vault.compute_audit_hash(
                tenant_id=str(row["tenant_id"]),
                seq=seq,
                created_at=str(row["created_at"]),
                server_id=str(row["server_id"]),
                proxy_token_id=str(row["proxy_token_id"]),
                mcp_method=str(row["mcp_method"]),
                tool_name=str(row["tool_name"]),
                args_sha256=str(row["args_sha256"]),
                decision=str(row["decision"]),
                reason=str(row["reason"]),
                approval_id=str(row["approval_id"]),
                prev_hash=str(row["prev_hash"]),
            )
            if recomputed_hash != str(row["entry_hash"]):
                return {
                    "valid": False,
                    "checked_entries": expected_seq - 1,
                    "head_hash": head_hash,
                    "failed_seq": seq,
                    "failure_reason": "ENTRY_HASH_TAMPERED",
                }
            if not vault.verify_audit_signature(
                str(row["entry_hash"]), str(row["hmac_signature"])
            ):
                return {
                    "valid": False,
                    "checked_entries": expected_seq - 1,
                    "head_hash": head_hash,
                    "failed_seq": seq,
                    "failure_reason": "HMAC_SIGNATURE_INVALID",
                }
            expected_prev = recomputed_hash
            head_hash = recomputed_hash
            expected_seq += 1

        return {
            "valid": True,
            "checked_entries": len(rows),
            "head_hash": head_hash,
            "failed_seq": None,
            "failure_reason": None,
        }

    # ========================================================================
    # Stripe Billing & Webhook Idempotency
    # ========================================================================

    def get_tenant_billing(self, tenant_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                """
                SELECT t.id AS tenant_id, t.slug AS tenant_slug, t.plan_tier,
                       b.stripe_customer_id, b.stripe_subscription_id, b.stripe_price_id,
                       b.subscription_status, b.current_period_end, b.cancel_at_period_end,
                       b.updated_at
                FROM tenants t
                LEFT JOIN tenant_billing b ON b.tenant_id = t.id
                WHERE t.id = ?
                """,
                (tenant_id,),
            )
        if row is None:
            return {
                "tenant_id": tenant_id,
                "plan_tier": "cloud_free",
                "stripe_customer_id": "",
                "stripe_subscription_id": "",
                "stripe_price_id": "",
                "subscription_status": "none",
                "current_period_end": None,
                "cancel_at_period_end": False,
                "updated_at": None,
            }
        return {
            "tenant_id": str(row["tenant_id"]),
            "tenant_slug": str(row["tenant_slug"]),
            "plan_tier": str(row["plan_tier"] or "cloud_free"),
            "stripe_customer_id": str(row.get("stripe_customer_id") or ""),
            "stripe_subscription_id": str(row.get("stripe_subscription_id") or ""),
            "stripe_price_id": str(row.get("stripe_price_id") or ""),
            "subscription_status": str(row.get("subscription_status") or "none"),
            "current_period_end": row.get("current_period_end"),
            "cancel_at_period_end": bool(row.get("cancel_at_period_end") or 0),
            "updated_at": row.get("updated_at"),
        }

    def get_tenant_id_by_stripe_customer(self, stripe_customer_id: str) -> Optional[str]:
        cid = (stripe_customer_id or "").strip()
        if not cid:
            return None
        with self._conn() as conn:
            row = self._fetchone(
                conn,
                "SELECT tenant_id FROM tenant_billing WHERE stripe_customer_id = ? LIMIT 1",
                (cid,),
            )
        return str(row["tenant_id"]) if row is not None else None

    def upsert_tenant_billing(
        self,
        tenant_id: str,
        *,
        stripe_customer_id: Optional[str] = None,
        stripe_subscription_id: Optional[str] = None,
        stripe_price_id: Optional[str] = None,
        subscription_status: Optional[str] = None,
        current_period_end: Optional[float] = None,
        cancel_at_period_end: Optional[bool] = None,
        plan_tier: Optional[str] = None,
    ) -> Dict[str, Any]:
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = self._fetchone(
                        conn,
                        "SELECT * FROM tenant_billing WHERE tenant_id = ?",
                        (tenant_id,),
                    )
                    if existing is None:
                        self._exec(
                            conn,
                            """
                            INSERT INTO tenant_billing (
                                tenant_id, stripe_customer_id, stripe_subscription_id,
                                stripe_price_id, subscription_status, current_period_end,
                                cancel_at_period_end, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                tenant_id,
                                stripe_customer_id if stripe_customer_id is not None else "",
                                stripe_subscription_id if stripe_subscription_id is not None else "",
                                stripe_price_id if stripe_price_id is not None else "",
                                subscription_status if subscription_status is not None else "none",
                                current_period_end,
                                1 if cancel_at_period_end else 0,
                                now_iso,
                            ),
                        )
                    else:
                        new_cust = (
                            stripe_customer_id
                            if stripe_customer_id is not None
                            else str(existing["stripe_customer_id"])
                        )
                        new_sub = (
                            stripe_subscription_id
                            if stripe_subscription_id is not None
                            else str(existing["stripe_subscription_id"])
                        )
                        new_price = (
                            stripe_price_id
                            if stripe_price_id is not None
                            else str(existing["stripe_price_id"])
                        )
                        new_status = (
                            subscription_status
                            if subscription_status is not None
                            else str(existing["subscription_status"])
                        )
                        new_cpe = (
                            current_period_end
                            if current_period_end is not None
                            else existing["current_period_end"]
                        )
                        new_cap = (
                            (1 if cancel_at_period_end else 0)
                            if cancel_at_period_end is not None
                            else int(existing["cancel_at_period_end"] or 0)
                        )
                        self._exec(
                            conn,
                            """
                            UPDATE tenant_billing
                            SET stripe_customer_id = ?,
                                stripe_subscription_id = ?,
                                stripe_price_id = ?,
                                subscription_status = ?,
                                current_period_end = ?,
                                cancel_at_period_end = ?,
                                updated_at = ?
                            WHERE tenant_id = ?
                            """,
                            (
                                new_cust,
                                new_sub,
                                new_price,
                                new_status,
                                new_cpe,
                                new_cap,
                                now_iso,
                                tenant_id,
                            ),
                        )
                    if plan_tier is not None:
                        self._exec(
                            conn,
                            "UPDATE tenants SET plan_tier = ? WHERE id = ?",
                            (plan_tier, tenant_id),
                        )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                except Exception:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    raise
        return self.get_tenant_billing(tenant_id)

    def stripe_webhook_event_seen(self, event_id: str) -> bool:
        with self._conn() as conn:
            return (
                self._fetchone(conn, "SELECT 1 AS x FROM stripe_webhook_events WHERE event_id = ?", (event_id,))
                is not None
            )

    def record_stripe_webhook_event(
        self,
        event_id: str,
        event_type: str,
        tenant_id: str = "",
    ) -> bool:
        """
        Records a Stripe webhook event ID atomically.
        Returns True on first processing, False if the event ID was already recorded.
        """
        eid = (event_id or "").strip()
        if not eid:
            return False
        now_iso = utc_now_iso()
        with self._write_guard():
            with self._conn() as conn:
                if self.backend_name == "sqlite":
                    conn.execute("BEGIN IMMEDIATE;")
                try:
                    self._exec(
                        conn,
                        """
                        INSERT INTO stripe_webhook_events (event_id, event_type, tenant_id, processed_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (eid, event_type, tenant_id, now_iso),
                    )
                    if self.backend_name == "sqlite":
                        conn.execute("COMMIT;")
                    return True
                except sqlite3.IntegrityError:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    return False
                except Exception as exc:
                    if self.backend_name == "sqlite":
                        conn.execute("ROLLBACK;")
                    sqlstate = getattr(exc, "sqlstate", None)
                    if self.backend_name == "postgresql" and (
                        sqlstate == "23505"
                        or exc.__class__.__name__ == "UniqueViolation"
                    ):
                        return False
                    raise
