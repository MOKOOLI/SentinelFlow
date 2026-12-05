# Atomic Stripe webhook processing core

This stage adds the transactional persistence core. It is intentionally not an HTTP endpoint and is not mounted in the current Streamlit/connector deployment.

## Transaction model
1. The future ingress route must read a bounded raw request body and verify Stripe's signature before parsing or database access.
2. Normalize only allowlisted event fields with `normalize_verified_stripe_event`.
3. Open a database connection with a dedicated billing-worker identity and call `process_verified_stripe_event(conn, normalized)`.
4. The worker claims the provider event ID with a unique constraint, checks the stored SHA-256 digest, resolves the tenant from the server-owned Stripe customer mapping, applies the subscription/invoice mutation, and marks the receipt processed.
5. All steps run in one PostgreSQL transaction. Any mapping, validation, or SQL failure rolls back the receipt claim and billing mutation together.
6. Replays with the same event ID and digest return `duplicate`; the same event ID with a different digest is rejected.

## Tenant mapping rules
- Checkout completion requires an existing Stripe billing-account row for the verified tenant.
- A customer reference may be attached only when the stored provider customer reference is empty or already matches; an existing different customer is never overwritten.
- Subscription and invoice events resolve the tenant by Stripe customer reference. Event metadata is not accepted as authorization for those updates.
- Plan codes are allowlisted. An unpriced/unmapped subscription is rejected instead of silently assigning a default plan.
- Invoice amounts are non-negative integer minor units and currency is normalized to an ISO-style three-letter uppercase code.
- Raw event bodies are never stored. Only the event ID, digest, status, and timestamps are persisted.

## Not enabled yet
The database migration and role provisioning still require review. The receipts table has forced RLS and deliberately no tenant-runtime policy. Before activation, provision a dedicated worker identity with the minimum required table/function privileges and a narrowly scoped policy/function boundary; do not use the normal tenant runtime role or a superuser/BYPASSRLS connection. No Stripe endpoint is mounted, no credentials have been configured, and no Neon/Render/Production resources were changed.

## Validation
Tests cover atomic transaction boundaries, duplicate replay, digest mismatch, tenant/customer mismatch, tenant resolution from stored customer mappings, missing plan mappings, invoice upsert, and invalid amounts.
