# SaaS Billing & Subscription Center

## Included
- Owner-only tenant billing overview and invoice history.
- Provider-neutral billing account and subscription schema.
- Invoice amounts are stored as integer minor units with ISO 4217 currency codes.
- Provider event receipt table stores only an event reference and SHA-256 digest for idempotency/audit; raw webhook bodies are not persisted.
- No card PAN, CVC, bank credentials, provider API keys, or payment secrets are stored.

## Not activated
No checkout, payment capture, refunds, customer portal, webhook endpoint, or live provider connection is included in this stage. The UI explicitly reports that billing is not configured rather than displaying fabricated subscription or invoice records.

## Security
- Billing reads require the verified tenant Owner context.
- RLS is enabled and forced for all billing tables.
- Tenant runtime has SELECT policies only for billing account, subscription and invoice tables.
- The webhook receipt table has no tenant-runtime policy. A separate least-privilege worker role must verify provider signatures and process idempotent events.
- Apply migration `20261205_007_saas_billing.sql` only after review and provision least-privilege grants. It is not applied to Neon or Production by this PR.

## Provider integration
Stripe/Paddle are represented as provider codes only. Select a provider, configure secrets in the deployment secret manager, implement signature verification and replay protection, then test in provider sandbox before enabling checkout. Never trust client-submitted payment status.
