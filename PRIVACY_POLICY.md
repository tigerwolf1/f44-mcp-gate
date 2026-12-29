# Privacy Policy — `agenticaiproxy.com`

**Document Version:** 1.0  
**Operator:** `agenticaiproxy.com`  
**Privacy Contact:** `privacy@agenticaiproxy.com`

> **Legal Notice:** Privacy policy template — have qualified counsel review for GDPR, CCPA, and Australian Privacy Act applicability in your target markets.

---

## 1. What Data We Actually Collect
We minimize data collection to what the proxy and billing engine strictly require:
- **Pilot & Commercial License Inquiries:** Company name, work email address, role/fleet size, optional notes/domain submitted via `/v1/leads/pilot` or `/v1/sales/license-inquiry`.
- **Stripe Billing Data:** Subscription tier, Stripe customer/subscription IDs, customer email, and payment status delivered via verified Stripe webhooks. **We never see, touch, or store raw credit card numbers.**
- **Cryptographic Security Records:** Registered agent IDs, Ed25519 **public** keys, capability token hashes/JTIs, Notary certificate IDs, and SHA-256 / HMAC-SHA256 tamper-evident audit ledger entries.
- **Transient Network Metadata:** Client IP addresses are processed temporarily **in memory** by the sliding-window rate limiter to stop spam and DoS floods (not sold or used for ad tracking).

## 2. How We Use Data
- Provision and enforce paid licenses and Notary certificate verification (`/v1/certificates/{cert_id}/verify`).
- Respond to 30-day self-hosted pilot requests and commercial license inquiries.
- Maintain security, prevent abuse/SSRF/chargebacks, and verify audit-chain integrity.

## 3. Data Sharing & Zero Selling
- **We NEVER sell, rent, or trade personal data** to advertisers or data brokers.
- Third-party processors are limited strictly to infrastructure you enable: **Stripe** (payments), hosting/CDN (e.g., Fly.io / Render / Cloudflare), and optional SMTP/webhook endpoints configured by the operator.

## 4. Security Measures
- Fail-closed operator authentication (`X-Admin-Key` verified with constant-time `hmac.compare_digest`).
- Constant-time HMAC-SHA256 Stripe webhook verification with 300-second replay window.
- Strict HTTP security headers (`CSP`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`), SSRF blocking, and non-root container execution.

## 5. Retention & Deletion Requests
- Audit chain entries remain append-only for cryptographic integrity while a workspace operates.
- To request export or deletion of your inquiry/lead contact information, email `privacy@agenticaiproxy.com` from the email address on file.
