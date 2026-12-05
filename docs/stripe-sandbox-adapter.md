# Stripe sandbox billing adapter

## Included in this stage
- Stripe Checkout Session creation using a server-side **test-mode key only** (\`sk_test_...\`).
- Server-owned price IDs; the browser cannot submit a price or amount.
- Tenant UUID is derived by the calling service from verified Owner context and attached as Stripe metadata.
- Success/cancel URLs are built from a configured HTTPS application origin.
- A per-attempt Stripe idempotency key is sent for checkout creation.
- Stripe webhook signature verification (\`Stripe-Signature\`, HMAC-SHA256, 5-minute timestamp tolerance).
- Strict allowlist and normalization for checkout, subscription, and invoice events.
- Payload digest only; the adapter never persists raw webhook bodies.

## Required sandbox configuration

Configure these only in a non-production secret manager when an authenticated checkout route and isolated webhook worker have been reviewed:

- \`STRIPE_SECRET_KEY=sk_test_...\`
- \`STRIPE_WEBHOOK_SECRET=whsec_...\`
- \`SENTINELFLOW_PUBLIC_APP_URL=https://your-sandbox-host.example\`
- \`SENTINELFLOW_STRIPE_PRICE_PILOT_MONTHLY=price_...\`
- \`SENTINELFLOW_STRIPE_PRICE_TEAM_MONTHLY=price_...\`
- \`SENTINELFLOW_STRIPE_PRICE_ENTERPRISE_MONTHLY=price_...\`

Never use an \`sk_live_\` key in this adapter. No secret is added to GitHub, Render, Neon, or Production by this PR.

## Important integration boundary

This commit provides tested provider primitives, **not an activated checkout or webhook endpoint**. The current Streamlit UI does not yet expose a checkout button, and \`connector_api.py\` is a separate ticket-ingestion gateway. We deliberately do not mount payment routes until:
1. Checkout can be called only after verified OIDC identity + active Owner membership is resolved server-side.
2. The billing migration is reviewed/applied and a separate least-privilege worker role can claim receipts and update only the mapped tenant billing records.
3. The worker resolves Stripe customer/subscription IDs against the server-owned tenant billing account; event metadata alone is never sufficient authorization.
4. Webhook receipt claiming, processing and billing updates are atomic/idempotent, with stale-processing recovery designed explicitly.
5. The deployment has a dedicated sandbox endpoint and rate limits.

The adapter does not mark a subscription active from a browser success redirect. A signed provider event and server-side reconciliation are required. No card numbers/CVC are collected or stored. Use Stripe test cards and synthetic tenant data only after the endpoint is implemented and deployed to a sandbox.

## Validation
Unit tests cover test-mode key enforcement, server-owned prices, tenant UUID validation, Checkout URL validation, signature/timestamp verification, tamper rejection, allowlisted event normalization, unpaid checkout rejection, subscription status validation, invoice minor-unit validation, and unsupported events.
