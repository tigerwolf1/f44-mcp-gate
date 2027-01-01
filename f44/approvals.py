"""
Synchronous Human-in-the-Loop Approval Coordinator with PostgreSQL LISTEN/NOTIFY.

Pauses an incoming MCP `tools/call` HTTP request in-flight while a human clicks
Approve / Deny / Deny & Kill Switch in Slack, webhook handler, or the dashboard:
- Wakes instantly via in-process `asyncio.Event`
- On PostgreSQL, broadcasts `NOTIFY f44_approvals, '<approval_id>'` and listens via
  `psycopg.AsyncConnection` so multi-replica workers wake instantaneously
- Also polls DB periodically as a safe fallback (and primary mechanism on SQLite)
- Auto-expires and burns `PENDING -> EXPIRED` at deadline (never executes silently)
- Atomically binds approval consumption to exact `args_sha256` (`APPROVED -> CONSUMED`)
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict, Optional, Tuple

import httpx

from .crypto import SecretVault
from .db import Database
from .metrics import MetricsRegistry
from .slack import dispatch_approval_notifications, update_slack_approval_message

logger = logging.getLogger("f44.approvals")


class ApprovalCoordinator:
    def __init__(
        self,
        *,
        db: Database,
        vault: SecretVault,
        metrics: Optional[MetricsRegistry] = None,
        poll_interval_seconds: float = 0.1,
        http_client: Optional[httpx.AsyncClient] = None,
    ):
        self.db = db
        self.vault = vault
        self.metrics = metrics
        self.poll_interval_seconds = float(poll_interval_seconds)
        self._http_client = http_client
        self._events: Dict[str, asyncio.Event] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._pg_listener_task: Optional[asyncio.Task[None]] = None
        self._stop_listener = asyncio.Event()

    def _wake(self, approval_id: str) -> None:
        ev = self._events.get(approval_id)
        if ev is not None:
            ev.set()

    def _spawn(self, coro: Any) -> None:
        try:
            task = asyncio.create_task(coro)
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        except RuntimeError:
            pass

    async def start_pg_listener(self) -> None:
        """Starts background PostgreSQL `LISTEN f44_approvals` loop for multi-replica wakeups."""
        if self.db.backend_name != "postgresql" or self._pg_listener_task is not None:
            return
        self._stop_listener.clear()

        async def _listen_loop() -> None:
            import psycopg  # type: ignore[import-not-found]

            while not self._stop_listener.is_set():
                try:
                    async with await psycopg.AsyncConnection.connect(
                        self.db.database_url, autocommit=True
                    ) as aconn:
                        await aconn.execute("LISTEN f44_approvals")
                        async for notify in aconn.notifies():
                            if self._stop_listener.is_set():
                                break
                            self._wake(str(notify.payload))
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.warning("PG LISTEN f44_approvals reconnecting after error: %s", exc)
                    await asyncio.sleep(1.0)

        self._pg_listener_task = asyncio.create_task(_listen_loop())

    async def stop_pg_listener(self) -> None:
        self._stop_listener.set()
        if self._pg_listener_task is not None:
            self._pg_listener_task.cancel()
            try:
                await self._pg_listener_task
            except asyncio.CancelledError:
                pass
            self._pg_listener_task = None

    async def request_and_wait(
        self,
        *,
        tenant: Dict[str, Any],
        server: Dict[str, Any],
        proxy_token_id: str,
        tool_name: str,
        arguments_redacted: Dict[str, Any],
        args_sha256: str,
        rule_id: Optional[str],
        rule_name: str,
        timeout_seconds: int,
        dashboard_url: str = "",
    ) -> Tuple[str, Dict[str, Any]]:
        tenant_id = str(tenant["id"])
        approval = self.db.create_approval_request(
            tenant_id=tenant_id,
            server_id=str(server["id"]),
            proxy_token_id=proxy_token_id,
            tool_name=tool_name,
            arguments_redacted=arguments_redacted,
            args_sha256=args_sha256,
            rule_id=rule_id,
            rule_name=rule_name,
            timeout_seconds=timeout_seconds,
        )
        approval_id = str(approval["id"])
        ev = asyncio.Event()
        self._events[approval_id] = ev

        self._spawn(
            dispatch_approval_notifications(
                db=self.db,
                vault=self.vault,
                approval=approval,
                tenant=tenant,
                server=server,
                dashboard_url=dashboard_url,
                http_client=self._http_client,
            )
        )

        deadline = float(approval["expires_at"])
        try:
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    expired = self.db.expire_pending_approval(tenant_id, approval_id)
                    row = expired or self.db.get_approval_request(tenant_id, approval_id) or approval
                    if self.metrics:
                        self.metrics.inc_approval("EXPIRED")
                    self._spawn(
                        update_slack_approval_message(
                            db=self.db,
                            vault=self.vault,
                            approval=row,
                            resolution_label="Expired & Burned",
                            actor="system:timeout",
                            http_client=self._http_client,
                        )
                    )
                    return "EXPIRED", row

                wait_for = min(self.poll_interval_seconds, remaining)
                try:
                    await asyncio.wait_for(ev.wait(), timeout=wait_for)
                except asyncio.TimeoutError:
                    pass
                ev.clear()

                current = self.db.get_approval_request(tenant_id, approval_id)
                if current is None:
                    return "DENIED", approval
                status = str(current["status"])
                if status == "PENDING":
                    continue
                if status == "APPROVED":
                    consumed = self.db.consume_approved_request(
                        tenant_id, approval_id, args_sha256
                    )
                    if consumed is not None:
                        if self.metrics:
                            self.metrics.inc_approval("CONSUMED")
                        return "CONSUMED", consumed
                    if self.metrics:
                        self.metrics.inc_approval("DENIED")
                    return "DENIED", current
                if status == "KILLED":
                    if self.metrics:
                        self.metrics.inc_approval("KILLED")
                    return "KILLED", current
                if status == "EXPIRED":
                    if self.metrics:
                        self.metrics.inc_approval("EXPIRED")
                    return "EXPIRED", current
                if self.metrics:
                    self.metrics.inc_approval("DENIED")
                return "DENIED", current
        except asyncio.CancelledError:
            # The agent hung up. Close the request so a later click cannot approve a call nobody is waiting for.
            expired = self.db.expire_pending_approval(tenant_id, approval_id, decided_by="system:client_disconnected")
            if expired is not None:
                self._spawn(
                    update_slack_approval_message(
                        db=self.db,
                        vault=self.vault,
                        approval=expired,
                        resolution_label="Expired (agent disconnected)",
                        actor="system:client_disconnected",
                        http_client=self._http_client,
                    )
                )
            raise
        finally:
            self._events.pop(approval_id, None)

    def resolve(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        decision: str,
        decided_by: str,
        note: str = "",
    ) -> Optional[Dict[str, Any]]:
        norm = decision.upper().strip()
        if norm == "APPROVE":
            new_status = "APPROVED"
            engage_kill = False
            label = "Approved Once"
        elif norm == "DENY":
            new_status = "DENIED"
            engage_kill = False
            label = "Denied"
        elif norm in ("DENY_KILL", "KILL"):
            new_status = "KILLED"
            engage_kill = True
            label = "Denied & Kill Switch Engaged"
        else:
            raise ValueError(f"Unsupported approval decision '{decision}'.")

        updated = self.db.decide_approval(
            tenant_id=tenant_id,
            approval_id=approval_id,
            new_status=new_status,
            decided_by=decided_by,
            note=note,
        )
        if updated is None:
            return None

        self._wake(approval_id)
        try:
            self.db.pg_notify("f44_approvals", approval_id)
        except Exception:
            pass

        if engage_kill:
            self.engage_kill_switch(
                tenant_id=tenant_id,
                server_id=str(updated["server_id"]),
                reason=note or f"Kill switch engaged from approval {approval_id}",
                actor=decided_by,
            )

        self._spawn(
            update_slack_approval_message(
                db=self.db,
                vault=self.vault,
                approval=updated,
                resolution_label=label,
                actor=decided_by,
                http_client=self._http_client,
            )
        )
        return updated

    def engage_kill_switch(
        self,
        *,
        tenant_id: str,
        reason: str,
        actor: str,
        server_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        state = self.db.set_kill_switch(
            tenant_id=tenant_id,
            active=True,
            reason=reason,
            server_id=server_id,
        )
        killed_ids = self.db.kill_pending_approvals(
            tenant_id=tenant_id,
            server_id=server_id,
            decided_by=actor,
        )
        for aid in killed_ids:
            self._wake(aid)
            try:
                self.db.pg_notify("f44_approvals", aid)
            except Exception:
                pass
        state["aborted_pending_approvals"] = killed_ids
        return state

    def disarm_kill_switch(
        self,
        *,
        tenant_id: str,
        server_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Clears ONE lock: the named server's, or the workspace-wide one when `server_id` is None.
        "Deny & Kill Switch" locks the single server, so a workspace disarm does not release it.
        `killed_servers` lists every server that is still locked afterwards, so callers can say so.
        """
        state = self.db.set_kill_switch(
            tenant_id=tenant_id,
            active=False,
            reason="",
            server_id=server_id,
        )
        state["killed_servers"] = self.db.list_killed_servers(tenant_id)
        return state
