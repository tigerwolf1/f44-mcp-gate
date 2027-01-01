# Changelog

## 3.4.0

- `F44_REQUIRE_TERMS=1` makes new workspaces accept the Terms of Service. The version accepted is recorded in the audit log.
- Terms of Service 2.2: business use, and a fuller liability section.

## 3.3.0

- Password reset by email. Links work once, for 30 minutes, and at most 3 are sent per account per hour. Setting a new password ends all of that user's sessions. Proxy tokens keep working.
- Billing: "Choose Pro" and "Choose Team" open the Billing tab after sign-in. Before, people signed in and landed on another tab.
- Billing: a workspace whose Stripe customer was made with a test key or another account can subscribe again.
- Billing: a workspace that already pays can no longer start a second subscription by mistake. Plan changes go through Manage Subscription.
- Billing: errors stay on the Billing tab instead of disappearing after 6 seconds, and the page waits for Stripe to confirm a payment.
- New settings: `F44_SMTP_HOST`, `F44_SMTP_PORT`, `F44_SMTP_USER`, `F44_SMTP_PASSWORD`, `F44_MAIL_FROM`.

## 3.2.2

- The Terms, Privacy Policy and homepage footer name the operator, Verify Agentic AI Pty Ltd (ACN 697 488 556).

## 3.2.1

- API docs are off unless `F44_OPENAPI_DOCS=1`. This replaces `ENABLE_OPENAPI_DOCS`, which is now ignored.
- `F44_CLOUDFLARE_ANALYTICS=1` lets Cloudflare Web Analytics run on public pages. It stays blocked on the dashboard.

## 3.2.0

### Fixed: kill switch
- "Deny & Kill Switch" locks one server, but every unlock button only cleared the workspace-wide lock, so the server stayed blocked while the dashboard said it was disarmed. Each lock is now listed with its own unlock button, and the API returns `killed_servers`.
- The homepage demo gives each run its own temporary workspace in a separate database, so one visitor cannot break it for the next.

### Fixed: security
- Tool definitions that arrived in an SSE reply skipped the poisoning scan, schema pinning and allow-list. Every transport now goes through the same checks.
- A tool name or session ID from outside could run script in the dashboard. Inline handlers are gone and the page CSP no longer allows inline script.
- Policy rules now match SQL that contains line breaks or comments. Rules with an invalid regex or operator are refused instead of saved as rules that never match. Slow regexes time out and block the call.
- Budgets reject negative, NaN and non-numeric amounts.
- Admins can no longer make themselves owner. Members can be removed.
- Rate limits no longer trust `CF-Connecting-IP` from a connection that did not come from Cloudflare.
- `/metrics` is off until configured. `/api/v1/health` returns only status and version.
- Agent-controlled text can no longer add formatting to Slack approval messages.
- HSTS, `security.txt`, webhook DNS pinning, a body limit that also covers chunked uploads.

### Fixed: reliability
- Long approval holds survive proxy timeouts, and a disconnected agent cancels its approval.
- A failed Stripe webhook is processed on retry instead of being skipped as a duplicate.
- Audit exports are complete (they stopped at 500 rows). Failed upstream calls are now audited.
- `--wrap` mode no longer mixes up replies when the server sends log messages.

### Added
- MCP 2026-07-28 support (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`).
- The advertised 10-server limit on Cloud Pro. `F44_FREE_MAX_SERVERS` sets one for free workspaces.

### Before upgrading
- `F44_MASTER_KEY` is now required at startup.
- New starter SQL rule applies to new workspaces only. Existing workspaces keep the rule they have.
