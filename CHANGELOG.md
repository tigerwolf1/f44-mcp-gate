# Changelog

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
