"""
Multi-Tenant Operator Dashboard UI (`/app`) for F-44 MCP Gate v3.1.
White clean-room laboratory + PCB circuit + F-44 glass tile backdrop.
Zero external CDNs, full XSS escaping via `textContent`/`esc()`.
"""

# Put in place of <!-- TERMS --> when F44_REQUIRE_TERMS=1.
TERMS_CHECKBOX = """<label for="su-terms" style="display:flex;gap:8px;align-items:flex-start;margin-top:16px;">
            <input id="su-terms" type="checkbox" style="width:auto;margin:3px 0 0;" />
            <span>I accept the <a href="/legal/terms" target="_blank" rel="noopener">Terms of Service</a> and have read the <a href="/legal/privacy" target="_blank" rel="noopener">Privacy Policy</a>.</span>
          </label>"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>F-44 | Agentic AI Proxy — Workspace Dashboard</title>
  <link rel="icon" href="/favicon.ico" />
  <style>
    :root {
      --bg: #f6f8fa;
      --surface: rgba(255, 255, 255, 0.88);
      --surface-2: #f1f4f8;
      --border: rgba(15, 23, 42, 0.10);
      --border-strong: rgba(15, 23, 42, 0.20);
      --text: #0b0d11;
      --muted: #4b5563;
      --accent: #f25c05;
      --accent-ink: #ffffff;
      --danger: #e53935;
      --warn: #d97706;
      --ok: #10a352;
      --term-bg: #0c1016;
      --term-ink: #e6edf5;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Inter, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    html {
      margin: 0;
      padding: 0;
      background: var(--bg);
    }
    body {
      margin: 0;
      padding: 0;
      min-height: 100vh;
      position: relative;
      isolation: isolate;
      background: transparent;
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    /* Subtle white-on-white PCB circuit pattern across the entire dashboard */
    body::before {
      content: "";
      position: fixed;
      inset: 0;
      z-index: -2;
      pointer-events: none;
      background-color: transparent;
      background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120' viewBox='0 0 120 120'%3E%3Cg fill='none' stroke='%230f172a' stroke-opacity='0.07' stroke-width='1'%3E%3Cpath d='M0 24h36l12 12h72M0 84h52l14-14h54M30 0v28l12 12v80M90 0v54l-14 14v52'/%3E%3Ccircle cx='36' cy='24' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='90' cy='54' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='52' cy='84' r='2.3' fill='%23ffffff'/%3E%3Ccircle cx='42' cy='40' r='2' fill='%23d4af37' fill-opacity='0.38' stroke='none'/%3E%3C/g%3E%3C/svg%3E");
      background-size: 240px 240px;
    }
    /* Glowing orange F glass tile backdrop shifted right so the full F shield stays visible */
    body::after {
      content: "";
      position: fixed;
      inset: 0;
      z-index: -1;
      pointer-events: none;
      background-image:
        linear-gradient(180deg, #f6f8fa 0%, rgba(246, 248, 250, 0.92) 22%, rgba(246, 248, 250, 0) 44%),
        linear-gradient(100deg, rgba(246, 248, 250, 0.90) 0%, rgba(246, 248, 250, 0.35) 52%, rgba(246, 248, 250, 0.0) 70%),
        url("/v1/assets/f-tile-bg.jpg");
      background-size: cover, cover, min(1180px, 80vw) auto;
      background-position: center, center, calc(100% + 110px) bottom;
      background-repeat: no-repeat;
      opacity: 0.98;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1220px; margin: 0 auto; padding: 20px; }
    .header-shell { position: sticky; top: 14px; z-index: 40; padding: 14px 20px 0; }
    header {
      max-width: 1180px;
      margin: 0 auto;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 10px 16px 10px 20px;
      border-radius: 14px;
      border: 1px solid rgba(255, 255, 255, 0.95);
      background: rgba(255, 255, 255, 0.88);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      box-shadow: 0 8px 28px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; letter-spacing: -0.02em; }
    .brand-link { display: inline-flex; align-items: center; gap: 8px; color: var(--text); text-decoration: none; }
    .brand-link:hover { text-decoration: none; }
    .brand-sep { color: rgba(15, 23, 42, 0.22); font-weight: 400; }
    .badge {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .badge.ok { color: #0a7a3c; border-color: rgba(16, 163, 82, 0.3); background: rgba(16, 163, 82, 0.10); }
    .badge.danger { color: #b91c1c; border-color: rgba(229, 57, 53, 0.32); background: rgba(229, 57, 53, 0.10); }
    .badge.warn { color: #b45309; border-color: rgba(217, 119, 6, 0.32); background: rgba(217, 119, 6, 0.10); }
    .btn {
      cursor: pointer;
      font-family: inherit;
      font-weight: 650;
      font-size: 13px;
      border-radius: 999px;
      padding: 8px 16px;
      border: 1px solid var(--border-strong);
      background: #ffffff;
      color: var(--text);
      transition: transform .15s, background .15s, border-color .15s;
    }
    .btn:hover { background: var(--surface-2); border-color: var(--text); transform: translateY(-1px); }
    .btn-primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); box-shadow: 0 6px 16px rgba(242, 92, 5, 0.22); }
    .btn-primary:hover { background: #dd5200; border-color: #dd5200; }
    .btn-danger { background: var(--danger); color: #fff; border-color: var(--danger); }
    .btn-danger:hover { background: #c62828; border-color: #c62828; }
    .btn-sm { padding: 5px 12px; font-size: 12px; }
    .card {
      background: var(--surface);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 22px;
      margin-bottom: 16px;
      box-shadow: 0 14px 36px rgba(15, 23, 42, 0.055), 0 1px 3px rgba(15, 23, 42, 0.04);
    }
    .card h2 { margin: 0 0 12px; font-size: 16px; letter-spacing: -0.02em; color: var(--text); }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 18px; }
    input, select, textarea {
      width: 100%;
      background: #ffffff;
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 10px;
      padding: 9px 12px;
      font-size: 14px;
      font-family: inherit;
      transition: border-color .15s, box-shadow .15s;
    }
    input:focus, select:focus, textarea:focus {
      outline: none;
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(242, 92, 5, 0.14);
    }
    label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin: 10px 0 4px; }
    .tabs { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 18px; }
    .tab {
      padding: 8px 15px;
      border-radius: 999px;
      cursor: pointer;
      border: 1px solid var(--border-strong);
      background: rgba(255, 255, 255, 0.88);
      color: var(--muted);
      font-size: 13px;
      font-weight: 600;
      transition: all .15s;
    }
    .tab:hover { color: var(--text); border-color: var(--text); }
    .tab.active { background: var(--text); color: #ffffff; border-color: var(--text); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 650; font-size: 12px; }
    .table-wrap { overflow-x: auto; }
    pre, code { font-family: var(--mono); }
    pre {
      background: var(--term-bg);
      color: var(--term-ink);
      border: 1px solid rgba(15, 23, 42, 0.18);
      border-radius: 10px;
      padding: 13px 15px;
      overflow-x: auto;
      font-size: 12px;
      margin: 8px 0;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .kill-banner {
      background: rgba(229, 57, 53, 0.08);
      border: 1px solid rgba(229, 57, 53, 0.45);
      color: #991b1b;
      padding: 12px 16px;
      border-radius: 12px;
      margin-bottom: 16px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .hidden { display: none !important; }
    .toast {
      position: sticky;
      top: 10px;
      z-index: 50;
      margin: 10px 0 14px;
      padding: 10px 14px;
      border-radius: 10px;
      font-family: var(--mono);
      font-size: 12px;
      border: 1px solid var(--border-strong);
      background: rgba(255, 255, 255, 0.94);
      box-shadow: 0 6px 18px rgba(15, 23, 42, 0.06);
    }
    .toast.err { border-color: rgba(229, 57, 53, 0.45); color: #b91c1c; background: rgba(254, 242, 242, 0.96); }
    .toast.ok { border-color: rgba(16, 163, 82, 0.4); color: #0a7a3c; background: rgba(240, 253, 244, 0.96); }
    .row-actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .auth-wrap {
      max-width: 780px;
      margin: 40px auto;
    }
    .auth-eyebrow {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--accent);
      margin-bottom: 8px;
      text-align: center;
    }
    .auth-title {
      margin: 0 0 8px;
      text-align: center;
      font-size: clamp(26px, 3vw, 34px);
      letter-spacing: -0.035em;
      color: var(--text);
    }
    .auth-sub {
      margin: 0 auto 24px;
      text-align: center;
      max-width: 520px;
      color: var(--muted);
      font-size: 14.5px;
    }
    @media (min-width: 1080px) {
      .auth-wrap {
        max-width: 680px;
        margin: 44px auto 44px clamp(16px, 3vw, 56px);
      }
      .auth-eyebrow,
      .auth-title,
      .auth-sub {
        text-align: left;
        margin-left: 0;
      }
    }
  </style>
</head>
<body>
  <div class="header-shell">
    <header>
      <div class="brand">
        <a href="/" class="brand-link">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4 3H20L18.2 7.2H8.8V10.6H16.6L14.9 14.6H8.8V21H4V3Z" fill="#F25C05"/>
          </svg>
          <span>F-44</span>
          <span class="brand-sep">|</span>
          <span style="font-weight:500;">Agentic AI Proxy</span>
        </a>
        <span class="badge">v3.3 Open-Core</span>
      </div>
      <div id="header-auth" class="row-actions hidden">
        <span id="tenant-pill" class="badge ok"></span>
        <span id="role-pill" class="badge"></span>
        <button id="kill-toggle-btn" class="btn btn-danger btn-sm" data-act="toggleKillSwitch">Kill Switch</button>
        <button class="btn btn-sm" data-act="logout">Sign Out</button>
      </div>
    </header>
  </div>

  <div class="container">
    <div id="global-msg" class="toast hidden"></div>

    <!-- Auth View -->
    <div id="auth-view" class="auth-wrap">
      <div class="auth-eyebrow">F-44 Workspace Control Plane</div>
      <h1 class="auth-title">Approve every risky MCP call.</h1>
      <p class="auth-sub">Manage upstream MCP servers, encrypted vault headers, Slack HITL approvals, policy rules, cumulative budgets, and tamper-evident audit chains.</p>
      <div class="grid-2">
        <div class="card">
          <h2>Sign In</h2>
          <label>Email</label>
          <input id="login-email" type="email" placeholder="you@company.com" />
          <label>Password</label>
          <input id="login-password" type="password" placeholder="Min 10 characters" />
          <div style="margin-top:16px;">
            <button class="btn btn-primary" data-act="doLogin">Sign In</button>
            <button class="btn" data-act="forgotPassword">Forgot password?</button>
          </div>
          <p id="forgot-msg" role="status" class="hidden" style="margin:14px 0 0;"></p>
        </div>
        <div class="card">
          <h2>Create Workspace</h2>
          <label>Workspace Name</label>
          <input id="su-ws" placeholder="Acme Security" />
          <label>Your Name</label>
          <input id="su-name" placeholder="Alex Rivera" />
          <label>Work Email</label>
          <input id="su-email" type="email" placeholder="alex@acme.io" />
          <label>Password (10+ chars)</label>
          <input id="su-password" type="password" placeholder="Strong passphrase" />
          <!-- TERMS -->
          <div style="margin-top:16px;">
            <button class="btn btn-primary" data-act="doSignup">Create Workspace</button>
          </div>
        </div>
      </div>
    </div>

    <!-- App View -->
    <div id="app-view" class="hidden">
      <div id="kill-banner" class="kill-banner hidden">
        <div id="kill-banner-text"></div>
        <div id="kill-banner-actions" class="row-actions"></div>
      </div>

      <div class="tabs">
        <button class="tab active" data-tab="approvals" data-act="switchTab" data-a1="approvals">Live Approvals</button>
        <button class="tab" data-tab="servers" data-act="switchTab" data-a1="servers">MCP Servers</button>
        <button class="tab" data-tab="tokens" data-act="switchTab" data-a1="tokens">Proxy Tokens</button>
        <button class="tab" data-tab="policies" data-act="switchTab" data-a1="policies">Policies</button>
        <button class="tab" data-tab="budgets" data-act="switchTab" data-a1="budgets">Budgets &amp; Taints</button>
        <button class="tab" data-tab="slack" data-act="switchTab" data-a1="slack">Slack &amp; Webhooks</button>
        <button class="tab" data-tab="audit" data-act="switchTab" data-a1="audit">Audit Chain</button>
        <button class="tab" data-tab="team" data-act="switchTab" data-a1="team">Team &amp; RBAC</button>
        <button class="tab" data-tab="billing" data-act="switchTab" data-a1="billing">Billing</button>
      </div>

      <!-- Approvals Tab -->
      <section id="tab-approvals" class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
          <h2 style="margin:0;">Human-in-the-Loop Approval Queue</h2>
          <button class="btn btn-sm" data-act="loadApprovals">Refresh</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Status</th><th>Tool</th><th>Matched Rule</th><th>Arguments (Redacted)</th><th>Decided By</th><th>Actions</th></tr></thead>
            <tbody id="approvals-body"></tbody>
          </table>
        </div>
      </section>

      <!-- Servers Tab -->
      <section id="tab-servers" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Register Upstream MCP Server</h2>
            <label>Slug (lowercase, hyphens)</label>
            <input id="srv-slug" placeholder="prod-postgres" />
            <label>Display Name</label>
            <input id="srv-name" placeholder="Production Postgres MCP" />
            <label>Upstream MCP URL</label>
            <input id="srv-url" placeholder="https://mcp.internal.example.com/mcp" />
            <label>Transport</label>
            <select id="srv-transport">
              <option value="streamable_http">Streamable HTTP (2025-03-26)</option>
              <option value="sse">Legacy HTTP+SSE (2024-11-05)</option>
            </select>
            <label>Upstream Auth Header (AES-256-GCM encrypted at rest, optional)</label>
            <input id="srv-auth-hdr" placeholder="Bearer your_upstream_secret" />
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="createServer">Add MCP Server</button>
            </div>
          </div>
          <div class="card">
            <h2>Connected MCP Servers</h2>
            <div id="servers-list"></div>
          </div>
        </div>
        <div id="pinned-tools-card" class="card hidden">
          <h2>Tool Integrity &amp; Rug-Pull Schema Pins</h2>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Tool</th><th>Status</th><th>SHA-256 Pin</th><th>Findings</th><th>Action</th></tr></thead>
              <tbody id="pinned-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Tokens Tab -->
      <section id="tab-tokens" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Mint Scoped Proxy Token</h2>
            <label>Token Label</label>
            <input id="tok-name" placeholder="Cursor laptop / LangGraph prod" />
            <label>Restrict to MCP Server (optional)</label>
            <select id="tok-server"><option value="">All workspace servers</option></select>
            <label>Allowed Tools Glob List (comma-separated, blank = all)</label>
            <input id="tok-tools" placeholder="read_*, query_db" />
            <label>Rate Limit (req / min)</label>
            <input id="tok-rl" type="number" value="120" />
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="createToken">Mint Token</button>
            </div>
            <div id="new-token-box" class="hidden" style="margin-top:12px;">
              <div class="badge warn">Copy now — shown once (only SHA-256 stored)</div>
              <pre id="new-token-val"></pre>
            </div>
          </div>
          <div class="card">
            <h2>Active Proxy Tokens</h2>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Prefix</th><th>Scope</th><th>Status</th><th>Action</th></tr></thead>
                <tbody id="tokens-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- Policies Tab -->
      <section id="tab-policies" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Add Policy Rule</h2>
            <label>Rule Name</label>
            <input id="pol-name" placeholder="Hold refunds over $500" />
            <label>Priority (lower runs first)</label>
            <input id="pol-prio" type="number" value="50" />
            <label>Tool Pattern (glob or re:...)</label>
            <input id="pol-pattern" placeholder="refund_* or *" />
            <label>Action</label>
            <select id="pol-action">
              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL (pause for Slack/human)</option>
              <option value="DENY">DENY (block immediately)</option>
              <option value="ALLOW">ALLOW</option>
            </select>
            <label>Arg Condition Path (optional, e.g. amount_usd or *)</label>
            <input id="pol-path" placeholder="amount_usd" />
            <label>Operator / Value</label>
            <div style="display:flex;gap:8px;">
              <select id="pol-op" style="width:45%;">
                <option value="">(no condition)</option>
                <option value="gt">gt (&gt;)</option>
                <option value="gte">gte (&gt;=)</option>
                <option value="lt">lt (&lt;)</option>
                <option value="eq">eq (=)</option>
                <option value="contains">contains</option>
                <option value="regex">regex</option>
              </select>
              <input id="pol-val" placeholder="500" style="width:55%;" />
            </div>
            <label>Approval Timeout (seconds)</label>
            <input id="pol-timeout" type="number" value="180" />
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="createPolicy">Add Rule</button>
            </div>
          </div>
          <div class="card">
            <h2>Ordered Policy Rules</h2>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Prio</th><th>Name</th><th>Pattern</th><th>Action</th><th></th></tr></thead>
                <tbody id="policies-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- Budgets & Taints Tab -->
      <section id="tab-budgets" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Anti-Salami-Slicing Budget Cap</h2>
            <label>Rule Name</label>
            <input id="bgt-name" placeholder="Max $1,000 refunds / hour" />
            <label>Tool Pattern</label>
            <input id="bgt-pattern" placeholder="refund_*" />
            <label>Argument Path (or __count__ for call cap)</label>
            <input id="bgt-arg" value="amount_usd" />
            <label>Max Cumulative Value / Window (sec)</label>
            <div style="display:flex;gap:8px;">
              <input id="bgt-max" type="number" value="1000" style="width:50%;" />
              <input id="bgt-win" type="number" value="3600" style="width:50%;" />
            </div>
            <label>Action When Exceeded</label>
            <select id="bgt-action">
              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL (escalate to Slack)</option>
              <option value="DENY">DENY (-32010 BUDGET_LIMIT_EXCEEDED)</option>
            </select>
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="createBudget">Add Budget Cap</button>
            </div>
          </div>
          <div class="card">
            <h2>Active Budget Rules</h2>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Tool / Arg</th><th>Cap</th><th>Action</th><th></th></tr></thead>
                <tbody id="budgets-body"></tbody>
              </table>
            </div>
          </div>
        </div>
        <div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <h2 style="margin:0;">Lethal-Trifecta Session Taints</h2>
            <button class="btn btn-sm" data-act="loadTaints">Refresh</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Session</th><th>Taint Level</th><th>Sources</th><th></th></tr></thead>
              <tbody id="taints-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Slack & Webhooks Tab -->
      <section id="tab-slack" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Connect Slack or Signed Webhook</h2>
            <label>Channel Type</label>
            <select id="chn-type" data-change="renderChannelFields">
              <option value="slack_bot">Slack Bot (recommended — in-place button updates)</option>
              <option value="slack_webhook">Slack Incoming Webhook</option>
              <option value="webhook">Generic Signed Webhook (HMAC-SHA256)</option>
            </select>
            <label>Channel Label</label>
            <input id="chn-name" placeholder="#secops-approvals" />
            <div id="chn-fields-slack_bot">
              <label>Slack Bot Token (xoxb-...)</label>
              <input id="chn-bot-token" type="password" placeholder="xoxb-..." />
              <label>Slack Channel ID (e.g. C01234567)</label>
              <input id="chn-channel-id" placeholder="C01234567" />
              <label>Slack Signing Secret (verifies Approve/Deny button clicks)</label>
              <input id="chn-signing-secret" type="password" placeholder="..." />
            </div>
            <div id="chn-fields-slack_webhook" class="hidden">
              <label>Slack Webhook URL</label>
              <input id="chn-slack-wh" placeholder="https://hooks.slack.com/services/..." />
              <label>Slack Signing Secret (needed for Approve/Deny buttons; without it the message only links here)</label>
              <input id="chn-slack-wh-secret" type="password" placeholder="..." />
            </div>
            <div id="chn-fields-webhook" class="hidden">
              <label>Webhook HTTPS URL</label>
              <input id="chn-wh-url" placeholder="https://your-app.example.com/f44-hook" />
              <label>Signing Secret (X-F44-Signature)</label>
              <input id="chn-wh-secret" type="password" placeholder="whsec_..." />
            </div>
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="createChannel">Save Channel (Encrypted)</button>
            </div>
            <pre id="slack-endpoints-hint" style="margin-top:12px;"></pre>
          </div>
          <div class="card">
            <h2>Connected Channels</h2>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Type</th><th>Status</th><th></th></tr></thead>
                <tbody id="channels-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- Audit Chain Tab -->
      <section id="tab-audit" class="card hidden">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;">
          <h2 style="margin:0;">Tamper-Evident Per-Tenant Audit Chain</h2>
          <div class="row-actions">
            <span id="audit-verify-badge" class="badge">Unverified</span>
            <button class="btn btn-sm" data-act="verifyAudit">Verify Chain</button>
            <a class="btn btn-sm" href="/api/v1/audit/export?format=csv">Export CSV</a>
            <a class="btn btn-sm" href="/api/v1/audit/export?format=json">Export JSON</a>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>#</th><th>Time</th><th>Method / Tool</th><th>Decision</th><th>Reason</th><th>Entry Hash</th></tr></thead>
            <tbody id="audit-body"></tbody>
          </table>
        </div>
      </section>

      <!-- Team Tab -->
      <section id="tab-team" class="hidden">
        <div class="grid-2">
          <div class="card">
            <h2>Add Workspace Member</h2>
            <label>Email</label>
            <input id="mem-email" type="email" placeholder="oncall@acme.io" />
            <label>Display Name</label>
            <input id="mem-name" placeholder="Sam Chen" />
            <label>Temporary Password (10+ chars)</label>
            <input id="mem-pw" type="password" placeholder="TempStrongPass123!" />
            <label>Role</label>
            <select id="mem-role">
              <option value="approver">approver (Approve/Deny + Kill Switch)</option>
              <option value="viewer">viewer (Read-only)</option>
              <option value="admin">admin (Full config + disarm Kill Switch)</option>
              <option value="owner">owner</option>
            </select>
            <div style="margin-top:14px;">
              <button class="btn btn-primary" data-act="addMember">Add Member</button>
            </div>
          </div>
          <div class="card">
            <h2>Workspace Members</h2>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Email</th><th>Role</th><th></th></tr></thead>
                <tbody id="team-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- Billing Tab -->
      <section id="tab-billing" class="hidden">
        <div class="card">
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
            <div>
              <h2 style="margin:0 0 6px;">Workspace Plan &amp; Stripe Billing</h2>
              <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
                <span id="bill-plan-badge" class="badge ok">plan: loading</span>
                <span id="bill-status-badge" class="badge">status: none</span>
                <span id="bill-mode-badge" class="badge">stripe: unconfigured</span>
              </div>
            </div>
            <div class="row-actions">
              <button class="btn btn-sm" data-act="loadBilling">Refresh</button>
              <button id="bill-portal-btn" class="btn btn-sm hidden" data-act="openBillingPortal">Manage Subscription</button>
            </div>
          </div>
          <div id="bill-msg" role="status" class="toast hidden"></div>
          <div id="bill-note" style="font-size:13px;color:var(--muted);margin-top:12px;"></div>
        </div>
        <div id="bill-plans-grid" class="grid-2"></div>
      </section>
    </div>
  </div>

<script>
  let state = { session: null, servers: [], currentPinnedServerId: null };

  function esc(v) {
    return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }
  function notify(msg, isErr=false) {
    const el = document.getElementById('global-msg');
    el.textContent = msg;
    el.className = 'toast ' + (isErr ? 'err' : 'ok');
    el.classList.remove('hidden');
    setTimeout(() => el.classList.add('hidden'), 6000);
  }
  async function api(path, opts={}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers||{}) },
      ...opts
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    return data;
  }

  async function init() {
    document.getElementById('slack-endpoints-hint').textContent =
      'Slack Interactivity URL: ' + location.origin + '/webhooks/slack/interactive\n' +
      'Slack Slash Command (/f44-kill): ' + location.origin + '/webhooks/slack/command';
    try {
      const me = await api('/api/v1/auth/me');
      enterApp(me);
    } catch (_) {
      if (state.session) return; // signed in while this check was still running
      document.getElementById('auth-view').classList.remove('hidden');
      document.getElementById('app-view').classList.add('hidden');
      document.getElementById('header-auth').classList.add('hidden');
    }
  }

  function enterApp(me) {
    state.session = me;
    document.getElementById('auth-view').classList.add('hidden');
    document.getElementById('app-view').classList.remove('hidden');
    document.getElementById('header-auth').classList.remove('hidden');
    document.getElementById('tenant-pill').textContent = me.tenant_slug;
    document.getElementById('role-pill').textContent = 'role: ' + me.role;
    refreshAll();
    openLinkedTab();
  }

  // Runs after sign-in too, so "Choose Pro" on the homepage and the return from Stripe both end on Billing.
  function openLinkedTab() {
    const qp = new URLSearchParams(location.search);
    if (!qp.has('billing') && qp.get('tab') !== 'billing') return;
    switchTab('billing');
    if (qp.get('billing') === 'success') waitForPlan();
    if (qp.get('billing') === 'canceled') billingMessage('Checkout was canceled. You have not been charged.');
    history.replaceState(null, '', location.pathname);
  }

  // Stripe reports a payment separately from sending the customer back, usually a few seconds later.
  async function waitForPlan() {
    for (let i = 0; i < 20; i++) {
      billingMessage('Checkout finished. Waiting for Stripe to confirm your plan...');
      await loadBilling();
      if (['active', 'trialing'].includes(state.subscriptionStatus)) return billingMessage('Your plan is active.');
      await new Promise(r => setTimeout(r, 3000));
    }
    billingMessage('Stripe has not confirmed this plan yet. Press Refresh in a few minutes. If it still is not active, contact support before paying again.', true);
  }

  function billingMessage(text, isErr=false) {
    const el = document.getElementById('bill-msg');
    el.textContent = text;
    el.className = 'toast ' + (isErr ? 'err' : 'ok');
  }

  // There are two kinds of lock: the whole workspace, and one server (set by "Deny + Kill").
  // Each is shown and released separately, so nothing is unlocked that the user did not choose.
  async function loadKill() {
    const k = await api('/api/v1/kill-switch');
    state.workspaceKilled = k.kill_switch_active;
    const servers = k.killed_servers || [];
    document.getElementById('kill-banner').classList.toggle('hidden', !k.kill_switch_active && !servers.length);
    document.getElementById('kill-banner-text').innerHTML = '<strong>KILL SWITCH ENGAGED:</strong> ' + [
      k.kill_switch_active ? 'every MCP call in this workspace is blocked.' : '',
      servers.length ? 'Calls are blocked on: ' + servers.map(s => '<code>' + esc(s.slug) + '</code>').join(', ') + '.' : '',
    ].join(' ');
    document.getElementById('kill-banner-actions').innerHTML =
      (k.kill_switch_active ? '<button class="btn btn-sm" data-act="disarmKillSwitch">Unlock workspace</button>' : '') +
      servers.map(s => `<button class="btn btn-sm" data-act="disarmServer" data-a1="${esc(s.id)}">Unlock ${esc(s.slug)}</button>`).join('');
    document.getElementById('kill-toggle-btn').textContent = k.kill_switch_active ? 'Unlock workspace' : 'Engage Kill Switch';
  }

  async function doLogin() {
    try {
      const data = await api('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('login-email').value,
          password: document.getElementById('login-password').value,
        })
      });
      enterApp(data.session);
    } catch (e) { notify(e.message, true); }
  }

  async function forgotPassword() {
    const email = document.getElementById('login-email').value.trim();
    const el = document.getElementById('forgot-msg');
    el.classList.remove('hidden');
    if (!email) {
      el.textContent = 'Type your email above, then press Forgot password? again.';
      document.getElementById('login-email').focus();
      return;
    }
    el.textContent = 'Sending...';
    try {
      el.textContent = (await api('/api/v1/auth/password/forgot', { method: 'POST', body: JSON.stringify({ email }) })).message;
    } catch (e) { el.textContent = e.message; }
  }

  async function doSignup() {
    const terms = document.getElementById('su-terms');
    if (terms && !terms.checked) {
      notify('Tick the box to accept the Terms of Service first.', true);
      return terms.focus();
    }
    try {
      const data = await api('/api/v1/auth/signup', {
        method: 'POST',
        body: JSON.stringify({
          workspace_name: document.getElementById('su-ws').value,
          display_name: document.getElementById('su-name').value,
          email: document.getElementById('su-email').value,
          password: document.getElementById('su-password').value,
          accept_terms: !!(terms && terms.checked),
        })
      });
      enterApp(data.session);
      notify('Workspace created with starter safety rules.');
    } catch (e) { notify(e.message, true); }
  }

  async function logout() {
    await api('/api/v1/auth/logout', { method: 'POST' }).catch(() => {});
    location.reload();
  }

  function switchTab(name) {
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    ['approvals','servers','tokens','policies','budgets','slack','audit','team','billing'].forEach(t => {
      document.getElementById('tab-' + t).classList.toggle('hidden', t !== name);
    });
  }

  async function refreshAll() {
    await Promise.all([loadKill(), loadApprovals(), loadServers(), loadTokens(), loadPolicies(), loadBudgets(), loadTaints(), loadChannels(), loadAudit(), loadTeam(), loadBilling()]);
  }

  async function loadBudgets() {
    const data = await api('/api/v1/budgets');
    document.getElementById('budgets-body').innerHTML = (data.budgets || []).map(b => `<tr>
      <td>${esc(b.name)}</td>
      <td><code>${esc(b.tool_pattern)} / ${esc(b.arg_path)}</code></td>
      <td>${esc(b.max_cumulative_value)} / ${esc(b.window_seconds)}s</td>
      <td><span class="badge ${b.action==='DENY'?'danger':'warn'}">${esc(b.action)}</span></td>
      <td><button class="btn btn-sm" data-act="deleteBudget" data-a1="${esc(b.id)}">Delete</button></td>
    </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted);">No budget caps configured.</td></tr>';
  }

  async function createBudget() {
    try {
      await api('/api/v1/budgets', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('bgt-name').value.trim(),
          tool_pattern: document.getElementById('bgt-pattern').value.trim() || '*',
          arg_path: document.getElementById('bgt-arg').value.trim() || '__count__',
          max_cumulative_value: parseFloat(document.getElementById('bgt-max').value || '1000'),
          window_seconds: parseInt(document.getElementById('bgt-win').value || '3600', 10),
          action: document.getElementById('bgt-action').value,
        })
      });
      notify('Cumulative budget rule added.');
      loadBudgets();
    } catch (e) { notify(e.message, true); }
  }

  async function deleteBudget(id) {
    try {
      await api('/api/v1/budgets/' + encodeURIComponent(id), { method: 'DELETE' });
      loadBudgets();
    } catch (e) { notify(e.message, true); }
  }

  async function loadTaints() {
    const data = await api('/api/v1/taints');
    document.getElementById('taints-body').innerHTML = (data.taints || []).map(t => `<tr>
      <td><code>${esc(t.session_key)}</code></td>
      <td><span class="badge ${t.taint_level==='INJECTION_DETECTED'?'danger':'warn'}">${esc(t.taint_level)}</span></td>
      <td>${esc((t.sources||[]).join(', '))}</td>
      <td><button class="btn btn-sm" data-act="clearTaint" data-a1="${esc(t.session_key)}">Clear</button></td>
    </tr>`).join('') || '<tr><td colspan="4" style="color:var(--muted);">All sessions clean.</td></tr>';
  }

  async function clearTaint(sessionKey) {
    try {
      await api('/api/v1/taints/' + encodeURIComponent(sessionKey), { method: 'DELETE' });
      notify('Session taint cleared.');
      loadTaints();
    } catch (e) { notify(e.message, true); }
  }

  async function loadApprovals() {
    const data = await api('/api/v1/approvals');
    const tb = document.getElementById('approvals-body');
    if (!data.approvals.length) {
      tb.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No approval holds yet.</td></tr>';
      return;
    }
    tb.innerHTML = data.approvals.map(a => {
      const cls = a.status === 'PENDING' ? 'warn' : (a.status === 'CONSUMED' || a.status === 'APPROVED' ? 'ok' : 'danger');
      const btns = a.status === 'PENDING'
        ? `<div class="row-actions">
             <button class="btn btn-primary btn-sm" data-act="decide" data-a1="${esc(a.id)}" data-a2="APPROVE">Approve Once</button>
             <button class="btn btn-sm" data-act="decide" data-a1="${esc(a.id)}" data-a2="DENY">Deny</button>
             <button class="btn btn-danger btn-sm" data-act="decide" data-a1="${esc(a.id)}" data-a2="DENY_KILL">Deny + Kill</button>
           </div>`
        : '<span style="color:var(--muted);">—</span>';
      return `<tr>
        <td><span class="badge ${cls}">${esc(a.status)}</span></td>
        <td><code>${esc(a.tool_name)}</code></td>
        <td>${esc(a.rule_name)}</td>
        <td><pre style="margin:0;max-width:340px;">${esc(JSON.stringify(a.arguments_redacted))}</pre></td>
        <td>${esc(a.decided_by || '—')}</td>
        <td>${btns}</td>
      </tr>`;
    }).join('');
  }

  async function decide(id, decision) {
    try {
      await api('/api/v1/approvals/' + encodeURIComponent(id) + '/decide', {
        method: 'POST',
        body: JSON.stringify({ decision })
      });
      notify('Decision recorded: ' + decision);
      loadApprovals(); loadAudit(); loadKill();
    } catch (e) { notify(e.message, true); }
  }

  async function setKill(body, doneMsg) {
    try {
      const res = await api('/api/v1/kill-switch', { method: 'POST', body: JSON.stringify(body) });
      const left = (res.killed_servers || []).map(s => s.slug);
      notify(doneMsg + (left.length ? ' Still locked: ' + left.join(', ') + '.' : ''));
      loadKill();
    } catch (e) { notify(e.message, true); }
  }
  function toggleKillSwitch() {
    return state.workspaceKilled
      ? disarmKillSwitch()
      : setKill({ active: true, reason: 'Manual toggle from dashboard' }, 'KILL SWITCH ENGAGED.');
  }
  function disarmKillSwitch() { return setKill({ active: false }, 'Workspace unlocked.'); }
  function disarmServer(id) { return setKill({ active: false, server_id: id }, 'Server unlocked.'); }

  async function loadServers() {
    const data = await api('/api/v1/servers');
    state.servers = data.servers || [];
    const sel = document.getElementById('tok-server');
    sel.innerHTML = '<option value="">All workspace servers</option>' +
      state.servers.map(s => `<option value="${esc(s.id)}">${esc(s.slug)} (${esc(s.name)})</option>`).join('');
    const list = document.getElementById('servers-list');
    if (!state.servers.length) {
      list.innerHTML = '<p style="color:var(--muted);">No MCP servers registered yet.</p>';
      return;
    }
    list.innerHTML = state.servers.map(s => `
      <div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong>${esc(s.name)}</strong>
          <span class="badge">${esc(s.transport)}</span>
        </div>
        <div style="font-size:12px;color:var(--muted);margin-top:4px;">Drop-in URL:</div>
        <pre>${esc(s.proxy_url)}</pre>
        <div class="row-actions">
          <button class="btn btn-sm" data-act="loadPinned" data-a1="${esc(s.id)}">Inspect Tool Pins</button>
          <button class="btn btn-sm" data-act="deleteServer" data-a1="${esc(s.id)}">Delete</button>
        </div>
      </div>`).join('');
  }

  async function createServer() {
    try {
      const hdr = document.getElementById('srv-auth-hdr').value.trim();
      const body = {
        slug: document.getElementById('srv-slug').value.trim(),
        name: document.getElementById('srv-name').value.trim(),
        upstream_url: document.getElementById('srv-url').value.trim(),
        transport: document.getElementById('srv-transport').value,
        headers: hdr ? { Authorization: hdr } : {},
      };
      await api('/api/v1/servers', { method: 'POST', body: JSON.stringify(body) });
      notify('MCP Server added with encrypted credentials & integrity pinning enabled.');
      loadServers();
    } catch (e) { notify(e.message, true); }
  }

  async function deleteServer(id) {
    try {
      await api('/api/v1/servers/' + encodeURIComponent(id), { method: 'DELETE' });
      loadServers();
    } catch (e) { notify(e.message, true); }
  }

  async function loadPinned(serverId) {
    state.currentPinnedServerId = serverId;
    const data = await api('/api/v1/servers/' + encodeURIComponent(serverId) + '/tools');
    document.getElementById('pinned-tools-card').classList.remove('hidden');
    const tb = document.getElementById('pinned-body');
    if (!data.tools.length) {
      tb.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No tools observed yet. Call tools/list through the proxy to auto-pin clean schemas.</td></tr>';
      return;
    }
    tb.innerHTML = data.tools.map(t => {
      const cls = t.status === 'PINNED' ? 'ok' : 'danger';
      const btn = t.status !== 'PINNED'
        ? `<button class="btn btn-sm" data-act="repinTool" data-a1="${esc(serverId)}" data-a2="${esc(t.tool_name)}">Approve &amp; Re-pin</button>`
        : '<span style="color:var(--muted);">Verified</span>';
      return `<tr>
        <td><code>${esc(t.tool_name)}</code></td>
        <td><span class="badge ${cls}">${esc(t.status)}</span></td>
        <td><code>${esc(String(t.schema_sha256).slice(0,16))}…</code></td>
        <td>${esc((t.findings||[]).join(', ') || 'None')}</td>
        <td>${btn}</td>
      </tr>`;
    }).join('');
  }

  async function repinTool(serverId, toolName) {
    try {
      await api('/api/v1/servers/' + encodeURIComponent(serverId) + '/tools/' + encodeURIComponent(toolName) + '/repin', { method: 'POST' });
      notify('Tool re-pinned: ' + toolName);
      loadPinned(serverId);
    } catch (e) { notify(e.message, true); }
  }

  async function loadTokens() {
    const data = await api('/api/v1/tokens');
    const tb = document.getElementById('tokens-body');
    tb.innerHTML = (data.tokens || []).map(t => `<tr>
      <td>${esc(t.name)}</td>
      <td><code>${esc(t.token_prefix)}</code></td>
      <td>${esc((t.allowed_tools||[]).join(', ') || '*')}</td>
      <td><span class="badge ${t.revoked_at ? 'danger' : 'ok'}">${t.revoked_at ? 'REVOKED' : 'ACTIVE'}</span></td>
      <td>${t.revoked_at ? '' : `<button class="btn btn-sm" data-act="revokeToken" data-a1="${esc(t.id)}">Revoke</button>`}</td>
    </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted);">No tokens yet.</td></tr>';
  }

  async function createToken() {
    try {
      const toolsRaw = document.getElementById('tok-tools').value.trim();
      const body = {
        name: document.getElementById('tok-name').value.trim(),
        server_id: document.getElementById('tok-server').value || null,
        allowed_tools: toolsRaw ? toolsRaw.split(',').map(s => s.trim()).filter(Boolean) : [],
        rate_limit_per_min: parseInt(document.getElementById('tok-rl').value || '120', 10),
      };
      const data = await api('/api/v1/tokens', { method: 'POST', body: JSON.stringify(body) });
      document.getElementById('new-token-box').classList.remove('hidden');
      document.getElementById('new-token-val').textContent = data.plaintext_token;
      loadTokens();
    } catch (e) { notify(e.message, true); }
  }

  async function revokeToken(id) {
    try {
      await api('/api/v1/tokens/' + encodeURIComponent(id), { method: 'DELETE' });
      loadTokens();
    } catch (e) { notify(e.message, true); }
  }

  async function loadPolicies() {
    const data = await api('/api/v1/policies');
    document.getElementById('policies-body').innerHTML = (data.rules || []).map(r => {
      const cls = r.action === 'DENY' ? 'danger' : (r.action === 'REQUIRE_APPROVAL' ? 'warn' : 'ok');
      return `<tr>
        <td>${esc(r.priority)}</td>
        <td>${esc(r.name)}</td>
        <td><code>${esc(r.tool_pattern)}</code></td>
        <td><span class="badge ${cls}">${esc(r.action)}</span></td>
        <td><button class="btn btn-sm" data-act="deletePolicy" data-a1="${esc(r.id)}">Delete</button></td>
      </tr>`;
    }).join('') || '<tr><td colspan="5" style="color:var(--muted);">No rules yet.</td></tr>';
  }

  async function createPolicy() {
    try {
      const path = document.getElementById('pol-path').value.trim();
      const op = document.getElementById('pol-op').value;
      const val = document.getElementById('pol-val').value;
      const conds = (path && op) ? [{ path, op, value: val }] : [];
      await api('/api/v1/policies', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('pol-name').value.trim(),
          priority: parseInt(document.getElementById('pol-prio').value || '50', 10),
          tool_pattern: document.getElementById('pol-pattern').value.trim() || '*',
          action: document.getElementById('pol-action').value,
          arg_conditions: conds,
          timeout_seconds: parseInt(document.getElementById('pol-timeout').value || '180', 10),
        })
      });
      notify('Policy rule added.');
      loadPolicies();
    } catch (e) { notify(e.message, true); }
  }

  async function deletePolicy(id) {
    try {
      await api('/api/v1/policies/' + encodeURIComponent(id), { method: 'DELETE' });
      loadPolicies();
    } catch (e) { notify(e.message, true); }
  }

  function renderChannelFields() {
    const t = document.getElementById('chn-type').value;
    ['slack_bot','slack_webhook','webhook'].forEach(k => {
      document.getElementById('chn-fields-' + k).classList.toggle('hidden', k !== t);
    });
  }

  async function loadChannels() {
    const data = await api('/api/v1/channels');
    document.getElementById('channels-body').innerHTML = (data.channels || []).map(c => `<tr>
      <td>${esc(c.name)}</td>
      <td><code>${esc(c.channel_type)}</code></td>
      <td><span class="badge ok">${c.enabled ? 'ENABLED' : 'OFF'}</span></td>
      <td><button class="btn btn-sm" data-act="deleteChannel" data-a1="${esc(c.id)}">Delete</button></td>
    </tr>`).join('') || '<tr><td colspan="4" style="color:var(--muted);">No channels connected yet.</td></tr>';
  }

  async function createChannel() {
    try {
      const t = document.getElementById('chn-type').value;
      let cfg = {};
      if (t === 'slack_bot') {
        cfg = {
          bot_token: document.getElementById('chn-bot-token').value.trim(),
          channel_id: document.getElementById('chn-channel-id').value.trim(),
          signing_secret: document.getElementById('chn-signing-secret').value.trim(),
        };
      } else if (t === 'slack_webhook') {
        cfg = {
          webhook_url: document.getElementById('chn-slack-wh').value.trim(),
          signing_secret: document.getElementById('chn-slack-wh-secret').value.trim(),
        };
      } else {
        cfg = {
          url: document.getElementById('chn-wh-url').value.trim(),
          signing_secret: document.getElementById('chn-wh-secret').value.trim(),
        };
      }
      await api('/api/v1/channels', {
        method: 'POST',
        body: JSON.stringify({ channel_type: t, name: document.getElementById('chn-name').value.trim(), config: cfg })
      });
      notify('Channel encrypted and saved.');
      loadChannels();
    } catch (e) { notify(e.message, true); }
  }

  async function deleteChannel(id) {
    try {
      await api('/api/v1/channels/' + encodeURIComponent(id), { method: 'DELETE' });
      loadChannels();
    } catch (e) { notify(e.message, true); }
  }

  async function loadAudit() {
    const data = await api('/api/v1/audit?limit=100');
    document.getElementById('audit-body').innerHTML = (data.entries || []).map(e => `<tr>
      <td>${esc(e.seq)}</td>
      <td style="font-size:12px;color:var(--muted);">${esc(String(e.created_at).slice(11,19))}</td>
      <td><code>${esc(e.mcp_method)}${e.tool_name ? ' / ' + esc(e.tool_name) : ''}</code></td>
      <td><span class="badge ${e.decision.startsWith('ALLOW') ? 'ok' : (e.decision === 'QUARANTINED' ? 'warn' : 'danger')}">${esc(e.decision)}</span></td>
      <td>${esc(e.reason)}</td>
      <td><code>${esc(String(e.entry_hash).slice(0,12))}…</code></td>
    </tr>`).join('') || '<tr><td colspan="6" style="color:var(--muted);">No audit events yet.</td></tr>';
  }

  async function verifyAudit() {
    try {
      const r = await api('/api/v1/audit/verify');
      const b = document.getElementById('audit-verify-badge');
      b.className = 'badge ' + (r.valid ? 'ok' : 'danger');
      b.textContent = r.valid ? ('VALID (' + r.checked_entries + ' entries)') : ('TAMPERED at #' + r.failed_seq);
    } catch (e) { notify(e.message, true); }
  }

  async function loadTeam() {
    const data = await api('/api/v1/members');
    document.getElementById('team-body').innerHTML = (data.members || []).map(m => `<tr>
      <td>${esc(m.display_name)}</td><td>${esc(m.email)}</td><td><span class="badge">${esc(m.role)}</span></td>
      <td><button class="btn btn-sm" data-act="removeMember" data-a1="${esc(m.user_id)}" data-a2="${esc(m.email)}">Remove</button></td>
    </tr>`).join('');
  }

  async function removeMember(id, email) {
    if (!confirm('Remove ' + email + ' from this workspace? They are signed out immediately.')) return;
    try {
      await api('/api/v1/members/' + encodeURIComponent(id), { method: 'DELETE' });
      notify(email + ' removed.');
      loadTeam();
    } catch (e) { notify(e.message, true); }
  }

  async function addMember() {
    try {
      await api('/api/v1/members', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('mem-email').value.trim(),
          display_name: document.getElementById('mem-name').value.trim(),
          password: document.getElementById('mem-pw').value,
          role: document.getElementById('mem-role').value,
        })
      });
      notify('Team member added.');
      loadTeam();
    } catch (e) { notify(e.message, true); }
  }

  async function loadBilling() {
    try {
      const data = await api('/api/v1/billing/status');
      const b = data.billing || {};
      const mode = data.stripe_mode || 'unconfigured';
      document.getElementById('bill-plan-badge').textContent = 'plan: ' + (b.plan_tier || 'cloud_free');
      const stEl = document.getElementById('bill-status-badge');
      const st = state.subscriptionStatus = b.subscription_status || 'none';
      stEl.textContent = 'status: ' + st;
      stEl.className = 'badge ' + ((st === 'active' || st === 'trialing') ? 'ok' : ((st === 'past_due' || st === 'canceled') ? 'danger' : ''));
      const modeEl = document.getElementById('bill-mode-badge');
      modeEl.textContent = 'stripe: ' + mode;
      modeEl.className = 'badge ' + (mode === 'live' ? 'ok' : (mode === 'test' ? 'warn' : ''));

      const portalBtn = document.getElementById('bill-portal-btn');
      portalBtn.classList.toggle('hidden', !b.stripe_customer_id || mode === 'unconfigured');

      const noteEl = document.getElementById('bill-note');
      if (mode === 'test') {
        noteEl.textContent = 'Sandbox Test Mode active — test checkouts do not charge real cards.';
      } else if (mode === 'unconfigured') {
        noteEl.textContent = 'Stripe billing is not yet active on this instance. Missing env: ' + (data.missing_env || []).join(', ');
      } else if (b.cancel_at_period_end && b.current_period_end) {
        noteEl.textContent = 'Subscription scheduled to cancel on ' + new Date(b.current_period_end * 1000).toLocaleDateString() + '.';
      } else if (b.current_period_end) {
        noteEl.textContent = 'Current billing period ends ' + new Date(b.current_period_end * 1000).toLocaleDateString() + '.';
      } else {
        noteEl.textContent = 'Self-host Apache-2.0 free forever, or upgrade this workspace to Managed Cloud.';
      }

      const grid = document.getElementById('bill-plans-grid');
      const paidPlans = (data.plans || []).filter(p => p.id === 'cloud_pro' || p.id === 'cloud_team');
      grid.innerHTML = paidPlans.map(p => {
        const isCurrent = b.plan_tier === p.id && !state.stripeCustomerMissing;
        const paying = ['active', 'trialing', 'past_due', 'unpaid'].includes(st) && !state.stripeCustomerMissing;
        const feats = (p.features || []).map(f => `<li style="margin:4px 0;">${esc(f)}</li>`).join('');
        let actionHtml = '';
        if (isCurrent) {
          actionHtml = '<span class="badge ok">Current Plan</span>';
        } else if (p.checkout_ready && paying) {
          actionHtml = `<button class="btn btn-primary" data-act="openBillingPortal">Change to ${esc(p.name)}</button>`;
        } else if (p.checkout_ready) {
          actionHtml = `<button class="btn btn-primary" data-act="startCheckout" data-a1="${esc(p.id)}">Upgrade to ${esc(p.name)}</button>`;
        } else {
          actionHtml = '<span class="badge warn">Stripe key not configured</span>';
        }
        return `<div class="card">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
            <div>
              <h2 style="margin:0;">${esc(p.name)}</h2>
              <div style="font-size:22px;font-weight:800;margin:6px 0;">$${esc(p.price_monthly_usd)} <span style="font-size:13px;font-weight:500;color:var(--muted);">USD / mo</span></div>
            </div>
            ${p.highlighted ? '<span class="badge warn">Recommended</span>' : ''}
          </div>
          <p style="font-size:13px;color:var(--muted);margin:6px 0 10px;">${esc(p.summary)}</p>
          <ul style="padding-left:18px;margin:0 0 14px;font-size:13px;color:var(--text);">${feats}</ul>
          ${actionHtml}
        </div>`;
      }).join('');
    } catch (e) {
      document.getElementById('bill-note').textContent = 'Billing load error: ' + e.message;
    }
  }

  async function startCheckout(planTier) {
    try {
      const res = await api('/api/v1/billing/checkout', {
        method: 'POST',
        body: JSON.stringify({ plan_tier: planTier })
      });
      if (res.url) {
        window.location.href = res.url;
      } else {
        throw new Error('Stripe did not return a checkout URL.');
      }
    } catch (e) { billingMessage(e.message, true); }
  }

  async function openBillingPortal() {
    try {
      const res = await api('/api/v1/billing/portal', { method: 'POST' });
      if (res.url) {
        window.location.href = res.url;
      } else {
        throw new Error('Stripe did not return a billing portal URL.');
      }
    } catch (e) {
      if (e.message.startsWith('STRIPE_CUSTOMER_MISSING')) {
        state.stripeCustomerMissing = true;
        await loadBilling();
      }
      billingMessage(e.message, true);
    }
  }

  // One listener instead of inline click attributes, so the page's CSP can refuse inline handlers.
  // Arguments are read from data-a1/data-a2 as plain text and are never parsed as code.
  const ACTIONS = { addMember, clearTaint, createBudget, createChannel, createPolicy, createServer, createToken, decide, deleteBudget, deleteChannel, deletePolicy, deleteServer, disarmKillSwitch, doLogin, doSignup, loadApprovals, loadBilling, loadPinned, loadTaints, logout, openBillingPortal, renderChannelFields, repinTool, revokeToken, startCheckout, switchTab, toggleKillSwitch, verifyAudit, disarmServer, removeMember, forgotPassword };
  function runAction(name, el) {
    if (Object.prototype.hasOwnProperty.call(ACTIONS, name)) ACTIONS[name](...['a1', 'a2'].filter(k => k in el.dataset).map(k => el.dataset[k]));
  }
  document.addEventListener('click', ev => {
    const el = ev.target.closest('[data-act]');
    if (el) runAction(el.dataset.act, el);
  });
  document.addEventListener('change', ev => {
    const el = ev.target.closest('[data-change]');
    if (el) runAction(el.dataset.change, el);
  });
  document.addEventListener('keydown', ev => {
    if (ev.key !== 'Enter') return;
    if (ev.target.id === 'login-password') doLogin();
    if (ev.target.id === 'su-password') doSignup();
  });

  init();
</script>
</body>
</html>
"""
