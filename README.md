# F-44 MCP Gate v3.2 (Apache-2.0 Open Core)

**Transparent drop-in reverse proxy, Human-in-the-Loop Slack approval gate, and runtime integrity firewall for the Model Context Protocol (MCP).**

Works out of the box with **Claude Code**, **Claude Desktop**, **Cursor**, **LangGraph**, and **OpenAI Agents SDK** — zero custom SDK rewrites.

---

## Real MCP Security Problems Solved

1. **Tool-Poisoning Scanner (`f44/tool_integrity.py`)** — Scans every `tools/list` name, description, and `inputSchema` for hidden Unicode spoofing, `<IMPORTANT>` / prompt-injection directives, concealment phrases, and `.env` / `~/.ssh` / API-key exfiltration lures. Quarantines poisoned tools before the LLM sees them.
2. **Cryptographic Rug-Pull Schema Pinning (`f44/mcp_proxy.py`)** — SHA-256 pins clean tool definitions on first sight (TOFU). If an upstream MCP server silently mutates a tool later, F-44 hides it and blocks calls (`-32008 TOOL_SCHEMA_DRIFT`) until an admin explicitly re-pins it.
3. **Lethal-Trifecta Session Taint & Markdown Exfil Neutralizer** — Neutralizes Markdown image exfiltration beacons (`[BLOCKED_MARKDOWN_EXFIL_IMAGE]`), detects indirect prompt injection inside tool responses, taints the session (`UNTRUSTED_DATA` / `INJECTION_DETECTED`), and automatically escalates subsequent non-read-only tool calls to synchronous Slack human approval.
4. **Anti-Salami-Slicing Cumulative Argument Budgets** — Stops agents from dodging single-call limits via many small calls (e.g., 3 × `$400` refunds crossing a `$1,000/hr` cumulative cap). Exceeding either `DENY`s (`-32010 BUDGET_LIMIT_EXCEEDED`) or escalates to Slack approval.
5. **Response Secret DLP Scrubbing** — Redacts leaked AWS keys, Stripe keys, GitHub tokens, PEM private keys, API keys, and DB URLs with passwords directly out of MCP responses before they enter model context.
6. **Synchronous Slack Approvals & Instant Kill Switch** — Pauses risky `tools/call` HTTP requests in-flight until a human clicks **Approve Once**, **Deny**, or **Deny & Kill Switch** in Slack (`X-Slack-Signature` HMAC-SHA256 verified) or `/app`. Uses **PostgreSQL `LISTEN/NOTIFY`** for instant multi-replica wakeups; auto-expires stale holds; `/f44-kill` halts a workspace immediately.
7. **DNS-Rebinding-Proof `PinnedIPTransport`** — Resolves DNS once, validates all returned IPs against SSRF blocklists, and pins outbound TCP/TLS sockets directly to the validated IP (preserving `Host` and TLS `sni_hostname`).
8. **Multi-Tenant PostgreSQL + SQLite WAL & RBAC** — Zero global write lock on PostgreSQL (per-tenant `pg_advisory_xact_lock` for audit chains), `scrypt` password hashing, AES-256-GCM encrypted upstream headers & Slack secrets, Policy-as-Code GitOps (`/api/v1/policies/export`, `/import`, `/simulate`), Prometheus `/metrics`, and tamper-evident audit chain exportable to CSV/JSON.

---

## Option A — Instant Local Laptop Protection (Zero Docker, Zero Cloud)

Wrap ANY local stdio MCP server inside Claude Desktop / Cursor:

```bash
python3 -m f44.stdio_bridge \
  --wrap "npx -y @modelcontextprotocol/server-filesystem /tmp" \
  --policy-file ./f44_policies.json
```

## Option B — 60-Second Self-Host (Docker Compose + PostgreSQL 16)

```bash
cp .env.example .env
# Edit .env and set F44_MASTER_KEY=$(openssl rand -hex 32) and POSTGRES_PASSWORD
docker compose up -d
```

- Landing page & live demo: `http://localhost:8010/`
- Workspace dashboard: `http://localhost:8010/app`
- Health check: `http://localhost:8010/api/v1/health`
- Prometheus metrics: `http://localhost:8010/metrics` (404 until you set `F44_METRICS_TOKEN`)

---

## Zero-Rewrite Client Integration

### Claude Code
```bash
claude mcp add --transport http prod-db \
  https://agenticaiproxy.com/t/YOUR_WORKSPACE/s/prod-db/mcp \
  --header "Authorization: Bearer f44_tok_YOUR_TOKEN"
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "prod-db": {
      "url": "https://agenticaiproxy.com/t/YOUR_WORKSPACE/s/prod-db/mcp",
      "headers": { "Authorization": "Bearer f44_tok_YOUR_TOKEN" }
    }
  }
}
```

### LangGraph / OpenAI Agents SDK
See the copy-paste tabs on `/` or inside `/app` → **MCP Servers** (`client_configs`).

---

## Running behind a proxy or load balancer

- Set `F44_PUBLIC_BASE_URL` to your public origin. Links in Slack messages, webhooks and client configs use it.
- Password reset needs `F44_PUBLIC_BASE_URL` and an SMTP account (`F44_SMTP_HOST`, `F44_SMTP_PORT`, `F44_SMTP_USER`, `F44_SMTP_PASSWORD`, `F44_MAIL_FROM`). Until they are set, "Forgot password?" says reset is unavailable.
- Approval holds can be longer than a proxy's idle timeout. After 5 seconds F-44 switches the reply to an event stream and sends a keep-alive every 15 seconds, so the proxy must not buffer `text/event-stream`.
- If the agent disconnects while waiting, the approval is cancelled and cannot be approved later.

## Running Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
