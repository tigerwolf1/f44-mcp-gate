# Privacy Policy: agenticaiproxy.com

Version 2.2, January 2027
Operator: Verify Agentic AI Pty Ltd (ACN 697 488 556), Queensland, Australia ("we", "us")
Contact: privacy@agenticaiproxy.com

This covers the hosted service. If you run F-44 yourself, your data stays on your own systems and we do not receive it.

## What we store
- Account: name, email address, role, and a scrypt hash of your password (not the password).
- Password reset requests: a SHA-256 hash of the link and when it was requested and used.
- Workspace settings: MCP server addresses, rules, budgets and team members.
- Credentials you give us for your MCP servers and Slack: encrypted with AES-256-GCM.
- Proxy tokens: a SHA-256 hash only. The token is shown once.
- Tool definitions from your MCP servers, so changes can be detected.
- Held calls: the tool name and its arguments, with secret-looking fields removed and long text shortened. Arguments can still contain personal information if your agent sends it.
- Audit log: time, tool name, decision, reason, and a hash of the arguments.
- Billing: plan, subscription status, and Stripe customer and subscription IDs. Stripe handles card details. We never receive them.

## What we do not store
The content of tool responses. It is checked in memory and passed on.

## Other information we handle
- Your IP address is held in memory to limit repeated requests.
- One sign-in cookie keeps you logged in for up to 7 days. There are no advertising or analytics cookies in the application.
- Cloudflare Web Analytics counts visits to our public pages. It does not run on the dashboard.
- The homepage demo runs on made-up data in a temporary workspace that is deleted within minutes.

## Who else handles data
- Fly.io hosts the application. Cloudflare carries traffic to it. Stripe handles payments. Resend delivers password reset emails.
- Slack and any webhook you connect receive the approval requests you ask us to send there.

These companies may handle data outside Australia. We do not sell personal information.

## How long we keep it
Account, workspace and audit records are kept while the workspace exists. To get a copy, correct something, or have a workspace deleted, email the contact above.

## Complaints
Email us first. If you are in Australia and not satisfied, you can contact the Office of the Australian Information Commissioner at oaic.gov.au.
