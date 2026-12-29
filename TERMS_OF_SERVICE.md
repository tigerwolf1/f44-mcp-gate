# Terms of Service — `agenticaiproxy.com`

**Document Version:** 1.0  
**Operator:** `agenticaiproxy.com` ("we", "us", "Operator")  
**Contact:** `legal@agenticaiproxy.com`

> **Legal Notice:** Standard SaaS and evaluation terms template — have qualified legal counsel in your governing jurisdiction review prior to public launch.

---

## 1. Acceptance of Terms
By accessing `agenticaiproxy.com`, running the live simulator, requesting a pilot, subscribing via Stripe, or using the F-44 Software, you agree to these Terms of Service, our [Commercial License Agreement](/legal/license), the root `LICENSE` file, and our [Privacy Policy](/legal/privacy).

## 2. Subscription Tiers & Billing
- **`$0` Free Evaluation Tier:** Strictly limited to **1 lifetime Ed25519 agent identity** with local logs only and **zero signed compliance certificates**. Revoke-and-swap cycling, key rotation cycling, or splitting fleets across duplicate free instances to avoid paid licensing is prohibited.
- **`$199/mo` Pro Control Plane:** Up to 25 active Ed25519 agents, Human-in-the-Loop approvals, and Notary-verified compliance certificates.
- **`$1,500/mo` Enterprise VPC Cluster:** Up to 500 active Ed25519 agents per cluster and enterprise compliance bundles.
- **One-Time Commercial Licenses:** Fixed-price `INTERNAL_SOURCE_4900` (`$4,900` Founding Cohort / `$7,500` standard) and `WHITELABEL_OEM_9500` (`$9,500` Founding Cohort / `$15,000` standard) are governed by the [Commercial License Agreement](/legal/license). Licensor retains 100% IP ownership.

## 3. Anti-Chargeback, Cancellation & Revocation
- Subscriptions renew monthly via Stripe until canceled.
- Upon cancellation, failed/unpaid status, refund, or payment dispute/chargeback, all active license tokens are immediately marked `REVOKED` or `PAST_DUE`, `/v1/audit/export` locks (`HTTP 402`), and public Notary certificate checks (`/v1/certificates/{cert_id}/verify`) immediately report `CERTIFICATE_REVOKED_LICENSE_INACTIVE`.
- Fraudulent chargebacks result in immediate account termination and permanent blacklist.

## 4. Acceptable Use & Anti-Abuse
You may NOT:
- Use the simulator, pilot form, buyout/license inquiry form, or API endpoints for DoS/flooding, SSRF probing against internal/cloud-metadata IPs, spam, or disposable-email abuse.
- Attempt to bypass rate limits, authentication (`X-Admin-Key`), honeypots, body-size limits, or license restrictions.
- Use the platform for unlawful surveillance, malware delivery, fraud, or unauthorized access to third-party systems.

## 5. Intellectual Property
All code, UI designs, cryptographic protocols, documentation, and trademarks belong exclusively to `agenticaiproxy.com`. **All Rights Reserved.**

## 6. Disclaimers & Liability Cap
The hosted service and Software are provided **"AS IS"** without warranty of uninterrupted availability or absolute security. Total aggregate liability is capped at the fees actually paid by you to us in the preceding **12 months** (or `USD $0` for free evaluation users). You remain solely responsible for actions executed by your AI agents.

## 7. Governing Law
These Terms are governed by the laws of `[INSERT GOVERNING JURISDICTION]`.
