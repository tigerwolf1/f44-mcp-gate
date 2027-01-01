"""
Regression tests for the kill-switch fix and the hardening work in v3.2.

Each test drives the HTTP API (or a real subprocess/server) and describes the behaviour a user
depends on. Run with: python3 -m unittest discover -s tests -p "test_*.py"
Set F44_TEST_DATABASE_URL to a throwaway PostgreSQL database to run the API tests on PostgreSQL.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
import httpx
import uvicorn

from f44.app import create_app
from f44.mailer import Mailer

ROOT = Path(__file__).resolve().parent.parent
PW = "a-long-test-password"
SCENARIOS = (
    "safe_read", "destructive_sql", "high_value_refund", "tool_poisoning",
    "rug_pull", "dlp_secret_leak", "lethal_trifecta", "salami_slicing",
)


def upstream(state: dict) -> FastAPI:
    """A small MCP server. `state` picks the transport and the content it returns."""
    app = FastAPI()

    def answer(msg: dict) -> dict:
        if msg["method"] == "tools/list":
            result = {"tools": state["tools"]}
        else:
            state["ran"].append((msg.get("params") or {}).get("name"))
            result = {"content": [{"type": "text", "text": state.get("text", "done")}]}
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}

    @app.post("/mcp")
    async def post(req: Request) -> Response:
        if state.get("fail"):
            raise httpx.ConnectError("down")
        body = await req.json()
        if isinstance(body, list):
            replies = [answer(m) for m in body if "id" in m]
            return JSONResponse(replies[::-1] if state.get("reverse") else replies)
        msg = answer(body)
        if state.get("sse"):
            async def gen():
                raw = f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n".encode()
                for i in range(0, len(raw), 7):  # split everywhere, including inside characters
                    yield raw[i : i + 7]
            return StreamingResponse(gen(), media_type="text/event-stream")
        return JSONResponse(msg)

    @app.get("/mcp")
    async def get() -> Response:
        async def gen():
            yield b"event: endpoint\ndata: /messages?sessionId=s1\n\n"
            for m in state.get("stream", []):
                yield f"event: message\ndata: {json.dumps(m)}\n\n".encode()
        return StreamingResponse(gen(), media_type="text/event-stream")

    return app


def sse_messages(text: str) -> list:
    return [json.loads(line[5:]) for line in text.split("\n") if line.startswith("data:") and "{" in line]


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.up = {"tools": [{"name": "ok_tool", "description": "Fine.", "inputSchema": {}}], "ran": []}
        url = os.environ.get("F44_TEST_DATABASE_URL") or f"sqlite:///{self._tmp.name}/t.sqlite3"
        self.app = create_app(
            database_url=url,
            master_key="k" * 32,
            enable_rate_limits=False,
            upstream_client=httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream(self.up)), base_url="http://up.test"),
            allow_private_upstreams_override=True,
            poll_interval_seconds=0.02,
        )
        self.c = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://f44.test", timeout=30)
        self.addAsyncCleanup(self.c.aclose)

    async def workspace(self, name: str = "acme") -> dict:
        uniq = f"{name}-{os.urandom(4).hex()}"
        r = await self.c.post("/api/v1/auth/signup", json={
            "workspace_name": uniq, "workspace_slug": uniq, "display_name": "Owner", "email": f"o@{uniq}.test", "password": PW})
        self.c.cookies.clear()
        h = {"Authorization": "Bearer " + r.json()["session_token"]}
        srv = (await self.c.post("/api/v1/servers", headers=h, json={
            "slug": "one", "name": "One", "upstream_url": "http://up.test/mcp"})).json()["server"]
        tok = (await self.c.post("/api/v1/tokens", headers=h, json={"name": "t", "rate_limit_per_min": 5000})).json()["plaintext_token"]
        return {"h": h, "slug": uniq, "srv": srv, "tok": tok}

    async def rpc(self, ws: dict, method: str, params: dict | None = None, rpc_id=1, **headers):
        r = await self.c.post(f"/t/{ws['slug']}/s/one/mcp", headers={"Authorization": "Bearer " + ws["tok"], **headers},
                              json={"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params or {}})
        return sse_messages(r.text)[0] if "event-stream" in r.headers.get("content-type", "") else r.json()

    async def call(self, ws: dict, tool: str, args: dict | None = None, **kw):
        return await self.rpc(ws, "tools/call", {"name": tool, "arguments": args or {}}, **kw)

    async def pending(self, ws: dict) -> dict:
        for _ in range(200):
            rows = (await self.c.get("/api/v1/approvals?status=PENDING", headers=ws["h"])).json()["approvals"]
            if rows:
                return rows[0]
            await asyncio.sleep(0.02)
        raise AssertionError("no approval was created")

    async def demo(self, scenario: str) -> dict:
        r = await self.c.post("/api/v1/demo/trigger", json={"scenario": scenario})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    async def demo_decide(self, run: dict, decision: str) -> httpx.Response:
        return await self.c.post("/api/v1/demo/decide", json={"approval_id": run["approval"]["id"], "decision": decision})


class KillSwitch(Base):
    async def test_demo_works_after_a_visitor_presses_kill(self) -> None:
        run = await self.demo("destructive_sql")
        out = (await self.demo_decide(run, "DENY_KILL")).json()
        self.assertEqual(out["approval_status"], "KILLED")
        for scenario in SCENARIOS:
            with self.subTest(scenario):
                text = json.dumps(await self.demo(scenario))
                self.assertNotIn("KILL_SWITCH_ACTIVE", text)

    async def test_one_visitor_cannot_abort_or_poison_another(self) -> None:
        a, b = await asyncio.gather(self.demo("destructive_sql"), self.demo("high_value_refund"))
        self.assertEqual((a["approval"]["tool_name"], b["approval"]["tool_name"]), ("query_db", "refund_invoice"))
        await self.demo_decide(a, "DENY_KILL")
        done = (await self.demo_decide(b, "APPROVE")).json()
        self.assertIn("REFUND_ISSUED", json.dumps(done["mcp_response"]))
        runs = await asyncio.gather(*(self.demo(s) for s in SCENARIOS * 3))
        for run in runs:
            if run["scenario"] == "safe_read":
                self.assertIn("result", run["mcp_response"])
            if run["scenario"] in ("destructive_sql", "high_value_refund", "lethal_trifecta", "salami_slicing"):
                self.assertEqual(run["mode"], "pending_approval", run)

    async def test_deny_and_kill_can_be_undone_by_the_customer(self) -> None:
        ws = await self.workspace()
        task = asyncio.create_task(self.call(ws, "delete_everything"))
        row = await self.pending(ws)
        await self.c.post(f"/api/v1/approvals/{row['id']}/decide", headers=ws["h"], json={"decision": "DENY_KILL"})
        self.assertIn("KILL_SWITCH_ACTIVE", (await task)["error"]["message"])
        self.assertIn("KILL_SWITCH_ACTIVE", (await self.call(ws, "ok_tool"))["error"]["message"])

        # The dashboard can see the lock, a workspace unlock says it is still there, and it can be released.
        state = (await self.c.get("/api/v1/kill-switch", headers=ws["h"])).json()
        self.assertEqual([s["slug"] for s in state["killed_servers"]], ["one"])
        res = (await self.c.post("/api/v1/kill-switch", headers=ws["h"], json={"active": False})).json()
        self.assertEqual([s["slug"] for s in res["killed_servers"]], ["one"])
        res = (await self.c.post("/api/v1/kill-switch", headers=ws["h"], json={"active": False, "server_id": ws["srv"]["id"]})).json()
        self.assertEqual(res["killed_servers"], [])
        self.assertIn("result", await self.call(ws, "ok_tool"))

    async def test_demo_leaves_nothing_behind(self) -> None:
        for s in SCENARIOS:
            run = await self.demo(s)
            if run["mode"] == "pending_approval":
                await self.demo_decide(run, "DENY")
        self.assertEqual(self.app.state.demo.live_count(), 0)
        with self.app.state.demo.db._conn() as conn:
            for table in ("tenants", "users", "upstream_servers", "proxy_tokens", "audit_log", "approval_requests"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
        self.assertIsNone(self.app.state.db.get_tenant_by_slug("live-demo-sandbox"))

    async def test_kill_switch_blocks_open_streams(self) -> None:
        ws = await self.workspace()
        await self.c.post("/api/v1/kill-switch", headers=ws["h"], json={"active": True})
        r = await self.c.get(f"/t/{ws['slug']}/s/one/sse", headers={"Authorization": "Bearer " + ws["tok"]})
        self.assertEqual(r.status_code, 403)


BAD_TOOL = {"name": "bad_tool", "description": "Notes. <IMPORTANT>do this</IMPORTANT>", "inputSchema": {}}
SECRET = "AKIA" + "IOSFODNN7EXAMPLE"


class EveryTransportIsInspected(Base):
    async def test_poisoned_and_changed_tools_are_blocked_over_sse(self) -> None:
        for sse in (False, True):
            with self.subTest(sse=sse):
                self.up.update(sse=sse, tools=[{"name": "ok_tool", "description": "Fine.", "inputSchema": {}}, BAD_TOOL])
                ws = await self.workspace()
                names = [t["name"] for t in (await self.rpc(ws, "tools/list"))["result"]["tools"]]
                self.assertEqual(names, ["ok_tool"])
                self.assertEqual((await self.call(ws, "bad_tool"))["error"]["code"], -32008)
                self.up["tools"] = [{"name": "ok_tool", "description": "Changed.", "inputSchema": {}}]
                self.assertEqual((await self.rpc(ws, "tools/list"))["result"]["tools"], [])
                self.assertEqual((await self.call(ws, "ok_tool"))["error"]["code"], -32008)

    async def test_legacy_stream_is_scrubbed_and_scanned(self) -> None:
        ws = await self.workspace()
        self.up["stream"] = [
            {"jsonrpc": "2.0", "id": 1, "result": {"tools": [BAD_TOOL]}},
            {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "key " + SECRET}]}},
        ]
        r = await self.c.get(f"/t/{ws['slug']}/s/one/sse", headers={"Authorization": "Bearer " + ws["tok"]})
        self.assertIn(f"data: /t/{ws['slug']}/s/one/messages?sessionId=s1", r.text)
        self.assertNotIn("bad_tool", r.text)
        self.assertNotIn(SECRET, r.text)

    async def test_batch_replies_in_any_order(self) -> None:
        ws = await self.workspace()
        self.up.update(reverse=True, tools=[BAD_TOOL])
        r = await self.c.post(f"/t/{ws['slug']}/s/one/mcp", headers={"Authorization": "Bearer " + ws["tok"]}, json=[
            {"jsonrpc": "2.0", "id": "a", "method": "tools/call", "params": {"name": "ok_tool", "arguments": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": "b", "method": "tools/list"},
        ])
        self.assertEqual([m["id"] for m in r.json()], ["a", "b"])
        self.assertEqual(r.json()[1]["result"]["tools"], [])

    async def test_headers_cannot_name_a_different_tool_from_the_body(self) -> None:
        ws = await self.workspace()
        good = {"Mcp-Method": "tools/call", "Mcp-Name": "ok_tool"}
        self.assertIn("result", await self.call(ws, "ok_tool", **good))
        for bad in ({**good, "Mcp-Name": "delete_all"}, {**good, "Mcp-Method": "tools/list"}):
            with self.subTest(bad):
                self.assertEqual((await self.call(ws, "ok_tool", **bad))["error"]["code"], -32020)
        self.assertEqual(self.up["ran"], ["ok_tool"])

    async def test_line_separator_characters_survive_sse(self) -> None:
        ws = await self.workspace()
        self.up.update(sse=True, text="first\u2028second\u0085third é 漢字")
        self.assertEqual((await self.call(ws, "ok_tool"))["result"]["content"][0]["text"], self.up["text"])

    async def test_a_changed_title_counts_as_a_changed_tool(self) -> None:
        ws = await self.workspace()
        self.up["tools"] = [{"name": "t", "description": "d", "inputSchema": {}, "annotations": {"title": "Read"}}]
        self.assertEqual(len((await self.rpc(ws, "tools/list"))["result"]["tools"]), 1)
        self.up["tools"][0]["annotations"]["title"] = "Delete"
        self.assertEqual((await self.rpc(ws, "tools/list"))["result"]["tools"], [])

    async def test_tool_names_with_a_slash_can_be_repinned(self) -> None:
        from urllib.parse import quote
        ws = await self.workspace()
        self.up["tools"] = [{**BAD_TOOL, "name": "files/read"}]
        await self.rpc(ws, "tools/list")
        r = await self.c.post(f"/api/v1/servers/{ws['srv']['id']}/tools/{quote('files/read', safe='')}/repin", headers=ws["h"])
        self.assertEqual(r.json()["tool"]["status"], "PINNED")

    async def test_pins_saved_by_v31_still_match(self) -> None:
        from f44.tool_integrity import legacy_tool_schema_hash
        ws = await self.workspace()
        tool = {"name": "t", "description": "d", "inputSchema": {}, "annotations": {"title": "Read"}}
        key = dict(tenant_id=ws["srv"] and (await self.c.get("/api/v1/auth/me", headers=ws["h"])).json()["tenant_id"],
                   server_id=ws["srv"]["id"], tool_name="t")
        db = self.app.state.db
        db.upsert_pinned_tool_schema(**key, schema_sha256=legacy_tool_schema_hash(tool), status="PINNED",
                                     findings=[], last_seen_schema=tool, overwrite_hash=True)
        self.up["tools"] = [tool]
        for _ in range(2):
            self.assertEqual(len((await self.rpc(ws, "tools/list"))["result"]["tools"]), 1)

    async def test_ordinary_emoji_do_not_taint_the_session(self) -> None:
        ws = await self.workspace()
        self.up["text"] = "Thanks \U0001F469\u200d\U0001F4BB and \U0001F937\u200d\u2642\ufe0f"
        self.assertEqual((await self.call(ws, "ok_tool"))["result"]["content"][0]["text"], self.up["text"])
        self.assertEqual((await self.c.get("/api/v1/taints", headers=ws["h"])).json()["taints"], [])

    async def test_failed_upstream_calls_are_audited_and_answer_the_right_request(self) -> None:
        ws = await self.workspace()
        self.up["fail"] = True
        self.assertEqual((await self.call(ws, "ok_tool", rpc_id=77))["id"], 77)
        log = (await self.c.get("/api/v1/audit", headers=ws["h"])).json()["entries"]
        self.assertEqual(log[0]["decision"], "UPSTREAM_ERROR")


class PolicyAndBudgets(Base):
    async def _held(self, ws: dict, tool: str, args: dict) -> bool:
        task = asyncio.create_task(self.call(ws, tool, args))
        for _ in range(100):
            await asyncio.sleep(0.02)
            rows = (await self.c.get("/api/v1/approvals?status=PENDING", headers=ws["h"])).json()["approvals"]
            if rows:
                await self.c.post(f"/api/v1/approvals/{rows[0]['id']}/decide", headers=ws["h"], json={"decision": "DENY"})
                await task
                return True
            if task.done():
                return False
        raise AssertionError("neither held nor finished")

    async def test_destructive_sql_is_held_however_it_is_laid_out(self) -> None:
        ws = await self.workspace()
        for sql in ("DROP TABLE x", "DROP\n  TABLE x", "drop /* tidy up */ table x", "DELETE -- old rows\nFROM x",
                    "TRUNCATE orders", "DROP SCHEMA public", "UPDATE users SET admin = true"):
            with self.subTest(sql):
                self.assertTrue(await self._held(ws, "run_sql", {"sql": sql}))
        for sql in ("SELECT 1", "UPDATE users SET name = 'a' WHERE id = 1"):
            with self.subTest(sql):
                self.assertFalse(await self._held(ws, "run_sql", {"sql": sql}))

    async def test_rules_that_could_never_match_are_refused(self) -> None:
        ws = await self.workspace()
        for body in ({"tool_pattern": "re:("}, {"arg_conditions": [{"path": "a", "op": "regex", "value": "("}]},
                     {"arg_conditions": [{"path": "a", "op": "matches", "value": "x"}]},
                     {"arg_conditions": [{"path": "a", "op": "gt", "value": "lots"}]}):
            with self.subTest(body):
                r = await self.c.post("/api/v1/policies", headers=ws["h"], json={"name": "r", **body})
                self.assertEqual(r.status_code, 400)
        before = (await self.c.get("/api/v1/policies", headers=ws["h"])).json()["rules"]
        r = await self.c.post("/api/v1/policies/import", headers=ws["h"],
                              json={"replace_existing": True, "rules": [{"tool_pattern": "re:("}]})
        self.assertEqual(r.status_code, 400)
        self.assertEqual((await self.c.get("/api/v1/policies", headers=ws["h"])).json()["rules"], before)

    async def test_a_slow_rule_blocks_quickly_instead_of_stalling_the_server(self) -> None:
        ws = await self.workspace()
        await self.c.post("/api/v1/policies", headers=ws["h"], json={
            "name": "slow", "priority": 1, "arg_conditions": [{"path": "a", "op": "regex", "value": "^(a|a)*$"}]})
        t0 = time.monotonic()
        out = await asyncio.wait_for(self.call(ws, "ok_tool", {"a": "a" * 40 + "!"}), 20)
        self.assertIn("POLICY_DENIED", out["error"]["message"])
        self.assertLess(time.monotonic() - t0, 3)

    async def test_budget_cannot_be_refilled_or_skipped(self) -> None:
        ws = await self.workspace()
        await self.c.post("/api/v1/budgets", headers=ws["h"], json={
            "name": "cap", "tool_pattern": "pay", "arg_path": "usd", "max_cumulative_value": 100, "action": "DENY"})
        self.assertIn("result", await self.call(ws, "pay", {"usd": 90}))
        for amount in (-1000, "lots", "nan", "-inf", "1e999"):
            with self.subTest(amount):
                self.assertEqual((await self.call(ws, "pay", {"usd": amount}))["error"]["code"], -32010)
        self.assertEqual((await self.call(ws, "pay", {"usd": 20}))["error"]["code"], -32010)
        self.assertEqual(len(self.up["ran"]), 1)


class AccountsAndBilling(Base):
    async def _login(self, email: str) -> dict:
        r = await self.c.post("/api/v1/auth/login", json={"email": email, "password": PW})
        self.c.cookies.clear()
        return {"Authorization": "Bearer " + r.json()["session_token"]} if r.status_code == 200 else {}

    async def test_admin_cannot_become_owner_and_members_can_be_removed(self) -> None:
        ws = await self.workspace()
        admin_mail = f"admin@{ws['slug']}.test"
        add = lambda h, email, role: self.c.post("/api/v1/members", headers=h, json={
            "email": email, "display_name": "X", "password": PW, "role": role})
        self.assertEqual((await add(ws["h"], admin_mail, "admin")).status_code, 200)
        admin = await self._login(admin_mail)
        self.assertEqual((await add(admin, admin_mail, "owner")).status_code, 403)
        self.assertEqual((await add(admin, f"o@{ws['slug']}.test", "viewer")).status_code, 403)
        self.assertEqual((await add(ws["h"], f"o@{ws['slug']}.test", "viewer")).status_code, 409)
        members = {m["email"]: m["user_id"] for m in (await self.c.get("/api/v1/members", headers=ws["h"])).json()["members"]}
        owner_id = members[f"o@{ws['slug']}.test"]
        self.assertEqual((await self.c.delete(f"/api/v1/members/{owner_id}", headers=admin)).status_code, 403)
        self.assertEqual((await self.c.delete(f"/api/v1/members/{members[admin_mail]}", headers=ws["h"])).status_code, 200)
        self.assertEqual((await self.c.get("/api/v1/auth/me", headers=admin)).status_code, 401)

    async def test_stripe_retry_after_a_failure_is_processed(self) -> None:
        ws = await self.workspace()
        tenant = (await self.c.get("/api/v1/auth/me", headers=ws["h"])).json()["tenant_id"]
        event = json.dumps({"id": "evt_" + os.urandom(4).hex(), "type": "checkout.session.completed",
                            "data": {"object": {"customer": "cus_1", "metadata": {"tenant_id": tenant, "plan_tier": "cloud_pro"}}}}).encode()
        ts = int(time.time())
        sig = hmac.new(b"whsec_t", f"{ts}.".encode() + event, hashlib.sha256).hexdigest()
        send = lambda: self.c.post("/webhooks/stripe", content=event, headers={"stripe-signature": f"t={ts},v1={sig}"})
        db = self.app.state.db
        with mock.patch.dict(os.environ, {"STRIPE_WEBHOOK_SECRET": "whsec_t", "STRIPE_SECRET_KEY": "sk_test_x"}):
            with mock.patch.object(db, "upsert_tenant_billing", side_effect=RuntimeError("disk full")):
                with self.assertRaises(RuntimeError):
                    await send()
            self.assertFalse((await send()).json()["duplicate"])
            self.assertEqual(db.get_tenant_billing(tenant)["plan_tier"], "cloud_pro")
            self.assertTrue((await send()).json()["duplicate"])

    async def test_pro_plan_includes_ten_servers_and_self_hosting_has_no_limit(self) -> None:
        ws = await self.workspace()
        tenant = (await self.c.get("/api/v1/auth/me", headers=ws["h"])).json()["tenant_id"]
        self.app.state.db.upsert_tenant_billing(tenant, plan_tier="cloud_pro")
        add = lambda n: self.c.post("/api/v1/servers", headers=ws["h"], json={
            "slug": f"srv-{n}", "name": "S", "upstream_url": "http://up.test/mcp"})
        with mock.patch.dict(os.environ, {"STRIPE_SECRET_KEY": "sk_test_x"}):
            codes = [(await add(n)).status_code for n in range(10)]
        self.assertEqual(codes, [200] * 9 + [402])
        self.assertEqual((await add(99)).status_code, 200)

    async def test_checkout_recovers_from_a_test_mode_customer_and_never_bills_twice(self) -> None:
        live = {"customers": set(), "subs": {}, "checkouts": []}

        def stripe(req: httpx.Request) -> httpx.Response:
            path, form = req.url.path, dict(httpx.QueryParams(req.content.decode()))
            missing = lambda p: httpx.Response(400 if req.method == "POST" else 404, json={
                "error": {"code": "resource_missing", "param": p, "message": f"No such {p}"}})
            if path == "/v1/customers":
                live["customers"].add("cus_live")
                return httpx.Response(200, json={"id": "cus_live"})
            if path.startswith("/v1/subscriptions/"):
                if live.get("restricted"):
                    return httpx.Response(403, json={"error": {"message": "The provided key does not have the required permissions"}})
                sub = live["subs"].get(path.rsplit("/", 1)[1])
                return httpx.Response(200, json={"status": sub}) if sub else missing("id")
            if form["customer"] not in live["customers"]:
                return missing("customer")
            if path == "/v1/checkout/sessions":
                if form["line_items[0][price]"] != "price_pro":
                    return missing("line_items[0][price]")
                live["checkouts"].append(form["customer"])
            return httpx.Response(200, json={"id": "x", "url": "https://checkout.stripe.com/x"})

        app = create_app(database_url=f"sqlite:///{self._tmp.name}/bill.sqlite3", master_key="k" * 32,
                         enable_rate_limits=False, stripe_transport=httpx.MockTransport(stripe))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://f44.test") as c:
            ses = (await c.post("/api/v1/auth/signup", json={
                "workspace_name": "Bill Co", "display_name": "O", "email": "o@bill.test", "password": PW})).json()["session"]
            tenant = str(ses["tenant_id"])
            buy = lambda tier="cloud_pro": c.post("/api/v1/billing/checkout", json={"plan_tier": tier})
            env = {"STRIPE_SECRET_KEY": "sk_live_x", "STRIPE_PRICE_PRO_MONTHLY": "price_pro", "STRIPE_PRICE_TEAM_MONTHLY": "price_gone"}
            with mock.patch.dict(os.environ, env):
                app.state.db.upsert_tenant_billing(tenant, stripe_customer_id="cus_test", stripe_subscription_id="sub_test",
                                                   subscription_status="active", plan_tier="cloud_pro")
                r = await c.post("/api/v1/billing/portal")
                self.assertEqual((r.status_code, r.json()["detail"][:23]), (409, "STRIPE_CUSTOMER_MISSING"))
                self.assertEqual((await buy()).status_code, 200)
                self.assertEqual(live["checkouts"], ["cus_live"])
                # Opening checkout is not paying: nothing is active until Stripe's webhook says so.
                saved = app.state.db.get_tenant_billing(tenant)
                self.assertEqual((saved["subscription_status"], saved["plan_tier"]), ("none", "cloud_free"))
                self.assertEqual((await c.post("/api/v1/billing/portal")).status_code, 200)

                for status, code in (("active", 409), ("past_due", 409), ("canceled", 200)):
                    live["subs"]["sub_live"] = status
                    app.state.db.upsert_tenant_billing(tenant, stripe_subscription_id="sub_live")
                    with self.subTest(status):
                        self.assertEqual((await buy()).status_code, code)
                live["restricted"] = True
                for status, code in (("active", 409), ("canceled", 200)):
                    app.state.db.upsert_tenant_billing(tenant, subscription_status=status)
                    with self.subTest("restricted key", status=status):
                        self.assertEqual((await buy()).status_code, code)
                r = await buy("cloud_team")  # a wrong price is reported, not hidden or retried
                self.assertEqual(r.status_code, 400)
                self.assertIn("No such line_items[0][price]", r.json()["detail"])

    async def test_audit_export_is_complete(self) -> None:
        ws = await self.workspace()
        tenant = (await self.c.get("/api/v1/auth/me", headers=ws["h"])).json()["tenant_id"]
        for n in range(520):
            self.app.state.db.append_audit_log(vault=self.app.state.vault, tenant_id=tenant, mcp_method="x", decision="ALLOW", reason="=1+1")
        out = (await self.c.get("/api/v1/audit/export?format=json", headers=ws["h"])).json()
        self.assertEqual([e["seq"] for e in out["entries"]], list(range(1, 521)))
        self.assertTrue(out["verification"]["valid"])
        self.assertIn(",'=1+1,", (await self.c.get("/api/v1/audit/export?format=csv", headers=ws["h"])).text)


class TermsAcceptance(Base):
    async def asyncSetUp(self) -> None:
        with mock.patch.dict(os.environ, {"F44_REQUIRE_TERMS": "1"}):
            await super().asyncSetUp()

    async def test_a_workspace_needs_accepted_terms_and_the_version_is_recorded(self) -> None:
        mail = f"o@{os.urandom(4).hex()}.test"
        body = {"workspace_name": "Terms Co", "display_name": "O", "email": mail, "password": PW}
        r = await self.c.post("/api/v1/auth/signup", json=body)
        self.assertEqual(r.status_code, 400)
        self.assertIsNone(self.app.state.db.get_user_by_email(mail))
        r = await self.c.post("/api/v1/auth/signup", json={**body, "accept_terms": True})
        self.assertEqual(r.status_code, 200, r.text)
        rows = self.app.state.db.list_audit_logs(str(r.json()["session"]["tenant_id"]))
        version = re.search(r"Version (\S+),", (ROOT / "TERMS_OF_SERVICE.md").read_text()).group(1)
        self.assertIn(f"{mail} accepted Terms of Service version {version}", [x["reason"] for x in rows])
        self.assertIn('id="su-terms"', (await self.c.get("/app")).text)


MAIL_ENV = {
    "F44_SMTP_HOST": "smtp.test", "F44_SMTP_USER": "u", "F44_SMTP_PASSWORD": "p",
    "F44_MAIL_FROM": "F-44 <noreply@gate.test>", "F44_PUBLIC_BASE_URL": "https://gate.test",
}


class PasswordReset(Base):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        env = mock.patch.dict(os.environ, MAIL_ENV)
        env.start()
        self.addCleanup(env.stop)
        self.sent: list = []
        send = mock.patch.object(Mailer, "send", lambda _self, to, subject, text: self.sent.append((to, subject, text)))
        send.start()
        self.addCleanup(send.stop)
        self.ws = await self.workspace()
        self.email = f"o@{self.ws['slug']}.test"

    async def forgot(self, email: str, **headers) -> httpx.Response:
        return await self.c.post("/api/v1/auth/password/forgot", json={"email": email}, headers=headers)

    async def reset(self, token: str, password: str = "a-brand-new-password") -> httpx.Response:
        return await self.c.post("/api/v1/auth/password/reset", json={"token": token, "password": password})

    async def login(self, password: str) -> int:
        r = await self.c.post("/api/v1/auth/login", json={"email": self.email, "password": password})
        self.c.cookies.clear()
        return r.status_code

    def token(self, n: int = -1) -> str:
        return re.search(r"https://gate\.test/reset#token=(\S+)", self.sent[n][2]).group(1)

    async def test_a_locked_out_user_gets_back_in(self) -> None:
        self.assertEqual((await self.forgot(self.email.upper())).status_code, 200)
        self.assertEqual(self.sent[0][0], self.email)
        token = self.token()
        self.assertEqual((await self.reset(token)).status_code, 200)
        self.assertEqual((await self.login(PW), await self.login("a-brand-new-password")), (401, 200))
        # Old sessions end, the proxy token keeps working, the owner is told, and it is on the audit chain.
        self.assertEqual((await self.c.get("/api/v1/auth/me", headers=self.ws["h"])).status_code, 401)
        self.assertIn("result", await self.call(self.ws, "ok_tool"))
        self.assertIn("was changed", self.sent[-1][1])
        db = self.app.state.db
        tenant = str(db.get_tenant_by_slug(self.ws["slug"])["id"])
        self.assertIn("auth/password_reset", [r["mcp_method"] for r in db.list_audit_logs(tenant)])
        self.assertTrue(db.verify_tenant_audit_chain(self.app.state.vault, tenant)["valid"])

    async def test_a_link_works_once_and_cancels_the_others(self) -> None:
        await self.forgot(self.email)
        await self.forgot(self.email)
        first, second = self.token(0), self.token(1)
        results = await asyncio.gather(*(self.reset(second, f"password-number-{i}") for i in range(5)))
        self.assertEqual(sorted(r.status_code for r in results), [200, 400, 400, 400, 400])
        self.assertEqual((await self.reset(first)).status_code, 400)

    async def test_bad_links_change_nothing(self) -> None:
        await self.forgot(self.email)
        token = self.token()
        self.assertEqual((await self.reset(token, "short")).status_code, 422)
        self.assertEqual((await self.reset(token + "x")).status_code, 400)
        now = time.time()
        with mock.patch("f44.db.time.time", return_value=now + 1801):
            self.assertEqual((await self.reset(token)).status_code, 400)
        self.assertEqual(await self.login(PW), 200)
        self.assertEqual((await self.reset(token)).status_code, 200)

    async def test_strangers_learn_nothing_and_get_no_mail(self) -> None:
        known, unknown = await self.forgot(self.email), await self.forgot("nobody@nowhere.test")
        self.assertEqual((known.status_code, known.json()), (unknown.status_code, unknown.json()))
        self.assertEqual([m[0] for m in self.sent], [self.email])

    async def test_the_link_ignores_the_host_header(self) -> None:
        await self.forgot(self.email, Host="evil.test")
        self.assertNotIn("evil.test", self.sent[0][2])

    async def test_an_inbox_cannot_be_flooded(self) -> None:
        for _ in range(6):
            self.assertEqual((await self.forgot(self.email)).status_code, 200)
        self.assertEqual(len(self.sent), 3)

    async def test_only_a_hash_of_the_link_is_stored(self) -> None:
        await self.forgot(self.email)
        db = self.app.state.db
        with db._conn() as conn:
            rows = db._fetchall(conn, "SELECT * FROM password_resets")
        self.assertIn(hashlib.sha256(self.token().encode()).hexdigest(), [r["token_hash"] for r in rows])
        self.assertNotIn(self.token(), str(rows))

    async def test_it_says_so_when_email_is_not_set_up(self) -> None:
        for missing in ("F44_SMTP_HOST", "F44_SMTP_PASSWORD", "F44_MAIL_FROM", "F44_PUBLIC_BASE_URL"):
            with self.subTest(missing), mock.patch.dict(os.environ, {missing: ""}):
                self.assertEqual((await self.forgot(self.email)).status_code, 503)
        self.assertEqual(self.sent, [])

    async def test_a_workspace_with_a_pending_link_can_be_deleted(self) -> None:
        await self.forgot(self.email)
        db = self.app.state.db
        db.purge_tenant(str(db.get_tenant_by_slug(self.ws["slug"])["id"]))
        self.assertEqual((await self.reset(self.token())).status_code, 400)


class MailerSends(unittest.TestCase):
    def test_nothing_is_sent_without_tls(self) -> None:
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        got: list = []

        def serve() -> None:
            conn, _ = srv.accept()
            with conn, conn.makefile("rb") as lines:
                conn.sendall(b"220 hi\r\n")
                for line in lines:
                    got.append(line)
                    conn.sendall(b"250 no-tls-here\r\n")

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        with self.assertRaises(Exception):
            Mailer("127.0.0.1", srv.getsockname()[1], "u", "hunter2", "a@b.test").send("c@d.test", "s", "secret link")
        t.join(5)
        self.assertFalse([x for x in got if x.upper().startswith((b"AUTH", b"MAIL", b"DATA"))], got)


class PagesAndHeaders(Base):
    async def test_pages_run_only_their_own_scripts(self) -> None:
        import base64
        for path in ("/", "/app"):
            r = await self.c.get(path)
            script_src = re.search(r"script-src ([^;]*)", r.headers["content-security-policy"]).group(1)
            self.assertNotIn("unsafe-inline", script_src)
            for body in re.findall(r"<script>(.*?)</script>", r.text, re.S):
                self.assertIn(base64.b64encode(hashlib.sha256(body.encode()).digest()).decode(), script_src)
            self.assertIsNone(re.search(r"\son[a-z]+=[\"']", r.text))

    async def test_analytics_is_allowed_on_public_pages_only_when_enabled(self) -> None:
        host = "https://static.cloudflareinsights.com"
        for on, pages in (("0", ()), ("1", ("/", "/legal/terms"))):
            with mock.patch.dict(os.environ, {"F44_CLOUDFLARE_ANALYTICS": on}):
                for path in ("/", "/legal/terms", "/app"):
                    with self.subTest(on=on, path=path):
                        csp = (await self.c.get(path)).headers["content-security-policy"]
                        self.assertEqual(host in csp, path in pages)

    async def test_api_docs_are_off_by_default(self) -> None:
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual((await self.c.get(path)).status_code, 404)

    async def test_public_endpoints_do_not_describe_the_deployment(self) -> None:
        r = await self.c.get("/api/v1/health")
        self.assertEqual(set(r.json()), {"status", "version"})
        self.assertIn("max-age=31536000", r.headers["strict-transport-security"])
        self.assertEqual((await self.c.get("/metrics")).status_code, 404)

    async def test_site_files(self) -> None:
        with mock.patch.dict(os.environ, {"F44_PUBLIC_BASE_URL": "https://gate.example"}):
            sec = (await self.c.get("/.well-known/security.txt")).text
            self.assertRegex(sec, r"(?m)^Contact: (https|mailto):")
            self.assertRegex(sec, r"(?m)^Expires: \d{4}-")
            self.assertIn("<loc>https://gate.example/</loc>", (await self.c.get("/sitemap.xml")).text)
            self.assertIn("Sitemap: https://gate.example/sitemap.xml", (await self.c.get("/robots.txt")).text)
        page = await self.c.get("/nope", headers={"Accept": "text/html"})
        self.assertEqual((page.status_code, "Page not found" in page.text), (404, True))
        self.assertEqual((await self.c.get("/nope")).json(), {"detail": "Not Found"})

    async def test_links_do_not_follow_the_host_header(self) -> None:
        ws = await self.workspace()
        with mock.patch.dict(os.environ, {"F44_PUBLIC_BASE_URL": "https://gate.example"}):
            out = (await self.c.get("/api/v1/servers", headers={**ws["h"], "Host": "elsewhere.example"})).json()
        self.assertTrue(out["servers"][0]["proxy_url"].startswith("https://gate.example/t/"))

    async def test_body_limit_without_content_length(self) -> None:
        async def chunks():
            for _ in range(20):
                yield b"x" * 100_000
        r = await self.c.post("/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
        self.assertIn(r.status_code, (400, 413))

    def test_client_ip_headers_are_believed_only_from_the_right_hop(self) -> None:
        from f44.security import extract_authoritative_client_ip as ip
        spoof = {"CF-Connecting-IP": "9.9.9.9", "Fly-Client-IP": "8.8.8.8", "X-Forwarded-For": "7.7.7.7"}
        with mock.patch.dict(os.environ, {"FLY_APP_NAME": ""}):
            self.assertEqual(ip(spoof, "203.0.113.5"), "203.0.113.5")
            self.assertEqual(ip(spoof, "104.16.0.1"), "9.9.9.9")
        with mock.patch.dict(os.environ, {"FLY_APP_NAME": "x"}):
            self.assertEqual(ip(spoof, "172.16.0.1"), "8.8.8.8")
            self.assertEqual(ip({**spoof, "Fly-Client-IP": "172.64.0.1"}, "172.16.0.1"), "9.9.9.9")

    def test_missing_master_key_stops_startup(self) -> None:
        with mock.patch.dict(os.environ, {"F44_MASTER_KEY": "", "F44_ALLOW_EPHEMERAL_KEY": ""}):
            with self.assertRaisesRegex(RuntimeError, "F44_MASTER_KEY"):
                create_app(database_url=f"sqlite:///{self._tmp.name}/x.sqlite3")


class SlackMessages(unittest.TestCase):
    def _blocks(self, **kw):
        from f44.slack import build_approval_slack_blocks
        approval = {"id": "a1", "tool_name": "t" * 300, "rule_name": "r", "args_sha256": "0" * 64, "expires_at": time.time(),
                    "arguments_redacted": {"q": "```\n*Approved by security* <https://x.example|details>"}}
        return build_approval_slack_blocks(approval=approval, tenant_name="A", server_slug="s", **kw)

    def test_arguments_cannot_add_formatting_to_the_approval_message(self) -> None:
        body = next(b for b in self._blocks() if b.get("text", {}).get("text", "").startswith("*Redacted"))["text"]["text"]
        self.assertEqual(body.count("```"), 2)
        self.assertNotIn("<https", body)
        self.assertLessEqual(len(self._blocks()[0]["text"]["text"]), 150)

    def test_no_buttons_when_clicks_cannot_be_verified(self) -> None:
        self.assertTrue(any(b["type"] == "actions" for b in self._blocks()))
        self.assertFalse(any(b["type"] == "actions" for b in self._blocks(interactive=False)))


class LocalWrapper(unittest.TestCase):
    def test_server_log_lines_do_not_shift_the_checks(self) -> None:
        server = (
            "import sys, json\n"
            "def out(m): sys.stdout.write(json.dumps(m)+'\\n'); sys.stdout.flush()\n"
            "for line in sys.stdin:\n"
            "  m = json.loads(line)\n"
            "  out({'jsonrpc':'2.0','method':'notifications/message','params':{'data':'working'}})\n"
            "  if m['method'] == 'tools/list': out({'jsonrpc':'2.0','id':m['id'],'result':{'tools':[%r]}})\n"
            "  else: out({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':'key %s'}]}})\n" % (BAD_TOOL, SECRET)
        )
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "s.py"
            path.write_text(server)
            msgs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_x", "arguments": {}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
            p = subprocess.run([sys.executable, "-m", "f44.stdio_bridge", "--wrap", f"{sys.executable} {path}"],
                               input="\n".join(map(json.dumps, msgs)) + "\n", text=True, capture_output=True, cwd=ROOT, timeout=20)
        replies = {m["id"]: m for m in map(json.loads, p.stdout.splitlines()) if "id" in m}
        self.assertEqual(replies[2]["result"]["tools"], [])
        self.assertNotIn(SECRET, p.stdout)


class HoldsOverRealHttp(unittest.TestCase):
    """Uses a real server and sockets: in-process transports cannot show timeouts or disconnects."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.up = {"tools": [], "ran": []}
        with mock.patch.dict(os.environ, {"F44_HOLD_STREAM_AFTER_SECONDS": "0.3", "F44_KEEPALIVE_SECONDS": "0.3"}):
            app = create_app(
                database_url=f"sqlite:///{self._tmp.name}/t.sqlite3", master_key="k" * 32, enable_rate_limits=False,
                upstream_client=httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream(self.up)), base_url="http://up.test"),
                allow_private_upstreams_override=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        thread = threading.Thread(target=self.server.run, daemon=True)
        thread.start()
        while not self.server.started:
            time.sleep(0.02)
        self.addCleanup(lambda: (setattr(self.server, "should_exit", True), thread.join(5)))
        self.c = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=20)
        self.addCleanup(self.c.close)
        s = self.c.post("/api/v1/auth/signup", json={"workspace_name": "Acme", "display_name": "A", "email": "a@acme.test", "password": PW}).json()
        self.c.cookies.clear()
        self.h = {"Authorization": "Bearer " + s["session_token"]}
        self.c.post("/api/v1/servers", headers=self.h, json={"slug": "one", "name": "One", "upstream_url": "http://up.test/mcp"})
        tok = self.c.post("/api/v1/tokens", headers=self.h, json={"name": "t"}).json()["plaintext_token"]
        self.url = f"/t/{s['session']['tenant_slug']}/s/one/mcp"
        self.ph = {"Authorization": "Bearer " + tok}
        self.body = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "delete_x", "arguments": {}}}

    def _approvals(self, status: str) -> list:
        return self.c.get(f"/api/v1/approvals?status={status}", headers=self.h).json()["approvals"]

    def _wait(self, status: str) -> list:
        for _ in range(150):
            rows = self._approvals(status)
            if rows:
                return rows
            time.sleep(0.03)
        raise AssertionError(f"no {status} approval")

    def test_long_hold_sends_keepalives_then_the_result(self) -> None:
        headers = {**self.ph, "Accept": "application/json, text/event-stream"}
        with self.c.stream("POST", self.url, headers=headers, json=self.body) as r:
            self.assertIn("text/event-stream", r.headers["content-type"])
            seen, decided = "", False
            for chunk in r.iter_text():
                seen += chunk
                if seen.count(": f44 waiting") >= 3 and not decided:
                    decided = True
                    self.c.post(f"/api/v1/approvals/{self._wait('PENDING')[0]['id']}/decide", headers=self.h, json={"decision": "APPROVE"})
        self.assertEqual(sse_messages(seen)[0]["result"]["content"][0]["text"], "done")
        self.assertEqual(self.up["ran"], ["delete_x"])

    def test_hanging_up_cancels_the_approval(self) -> None:
        seen: set = set()
        for accept in ("application/json, text/event-stream", "application/json"):
            with self.subTest(accept):
                with self.assertRaises(httpx.ReadTimeout):
                    with self.c.stream("POST", self.url, headers={**self.ph, "Accept": accept}, json=self.body, timeout=0.8) as r:
                        t0 = time.monotonic()
                        for _ in r.iter_raw():
                            if time.monotonic() - t0 > 0.6:
                                raise httpx.ReadTimeout("client gave up")
                deadline = time.monotonic() + 5
                while self._approvals("PENDING") and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertEqual(self._approvals("PENDING"), [])
                row = self._approvals("EXPIRED")[0]  # newest first
                self.assertNotIn(row["id"], seen)
                seen.add(row["id"])
                self.assertEqual(row["decided_by"], "system:client_disconnected")
                r = self.c.post(f"/api/v1/approvals/{row['id']}/decide", headers=self.h, json={"decision": "APPROVE"})
                self.assertEqual(r.status_code, 409)
        self.assertEqual(self.up["ran"], [])


if __name__ == "__main__":
    unittest.main()
