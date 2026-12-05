# Stripe Billing Worker — least-privilege PostgreSQL boundary

## Security model
Migration `20261205_008_billing_worker_rls.sql` creates a dedicated group role named `sf_billing_worker` with `NOLOGIN NOBYPASSRLS`. It retains FORCE ROW LEVEL SECURITY on the four billing tables and adds role-targeted policies that expose only rows where `provider_code = 'stripe'`.

The worker receives only the table/column privileges needed by the current event processor:
- Billing accounts: read tenant/customer mapping; update only customer reference and updated timestamp.
- Subscriptions: read tenant/provider/plan mapping; insert and update subscription reference, plan and lifecycle status.
- Invoices: read conflict-key ownership; insert and update the invoice fields consumed by the Stripe normalizer.
- Webhook receipts: read/insert/update idempotency metadata; no raw payload is stored.

No DELETE, TRUNCATE, table ownership, superuser, or RLS bypass is granted. No privileges are granted to `sf_tenant_runtime`.

## Provisioning the login principal
The migration creates a non-login group role. A database administrator must provision a separate login principal for the webhook service using the deployment's secret-management process, then grant membership:

```sql
CREATE ROLE sf_billing_worker_login LOGIN NOBYPASSRLS;
GRANT sf_billing_worker TO sf_billing_worker_login;
```

Set its password through the approved secret-management path; do not commit credentials or paste them into source control. Configure a separate worker-only database URL. Do not reuse the tenant runtime connection. Confirm the login is not a member of any broader role and cannot assume the runtime or migration owner role.

## Operational gate
This migration is staged for review only. It has not been applied to Neon or Production. The webhook route remains unmounted until:
1. The migration is reviewed and applied by an authorized database operator.
2. A dedicated login is provisioned and its effective privileges are verified.
3. Integration tests confirm Stripe rows are accessible while Paddle/manual rows and unrelated tables remain inaccessible.
4. A bounded HTTP ingress verifies the Stripe signature before passing normalized events to the worker.

## Important limitation
RLS policies scope rows by provider, not tenant, because a webhook worker must resolve Stripe customer references across tenants. The worker must therefore remain a narrowly isolated service with no general-purpose query interface. It must accept only normalized, signature-verified events and must never expose query functionality to callers.
