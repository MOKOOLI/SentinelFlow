# Stripe signed webhook HTTP ingress

## Endpoint

The connector FastAPI service exposes `POST /v1/webhooks/stripe`. This route is separate from the provider-neutral ticket endpoint and uses Stripe's native `Stripe-Signature` header format.

Processing sequence:
1. Require `STRIPE_WEBHOOK_SECRET` and the isolated `BILLING_WORKER_DATABASE_URL`.
2. Require JSON and enforce a 1 MB body limit while streaming.
3. Verify the Stripe HMAC-SHA256 signature and five-minute timestamp window against the exact raw body.
4. Normalize only the allowlisted checkout, subscription, and invoice fields.
5. Pass the normalized event to the atomic processor using only the dedicated billing-worker DSN.
6. Return an idempotent duplicate response for already-processed events.

Raw webhook bodies are held in memory only. The worker persists the event digest and allowlisted billing fields; it does not persist the raw payload.

## Required sandbox-only configuration

These values are intentionally not provisioned by this change:

- `STRIPE_WEBHOOK_SECRET=whsec_...`
- `BILLING_WORKER_DATABASE_URL=postgresql://<dedicated-worker-login>:...@<host>/<database>`

The database login must be a dedicated principal with membership in `sf_billing_worker`. Do not reuse `DATABASE_URL`, the tenant runtime identity, or a migration-owner credential. Do not configure a live Stripe secret in this pilot.

## HTTP outcomes

- `202`: processed or already-processed duplicate.
- `401`: invalid or expired signature.
- `413`: body exceeds 1 MB.
- `415`: non-JSON content type.
- `422`: unsupported event or a permanent billing ownership/safety rejection.
- `503`: missing service configuration or retryable persistence failure.

A 503 asks Stripe to retry. Error responses never include the chained database exception or connection details.

## Deployment and safety boundary

This code change does not add secrets, provision the worker login, apply migrations to Neon, configure Stripe, or deploy/activate the route. Before a sandbox endpoint can be enabled:
1. Review and apply migrations 007/008 through the authorized database process.
2. Provision and verify the isolated worker login and effective privileges.
3. Configure the two sandbox environment variables in a non-production service.
4. Register the exact HTTPS endpoint in a Stripe test-mode webhook and select only the supported event types.
5. Run end-to-end replay, duplicate, failure/retry, and provider-isolation checks.

No customer-facing message is sent. No automatic subscription activation is driven by a browser redirect. This route is not a full tenant-aware integration platform; the worker is intentionally cross-tenant only within Stripe billing rows and must remain isolated.
