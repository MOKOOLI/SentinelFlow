# Shared PostgreSQL AI Budget Ledger

## Architecture
This increment adds a PostgreSQL-backed ledger for provider request reservations and completed token usage. Every mutating transaction obtains a transaction-scoped advisory lock derived from the verified tenant UUID, then checks rate, token and concurrency limits and inserts a reservation in the same transaction. Settlement uses the same lock and records one usage event per reservation.

## Tenant isolation
- Requires a verified TenantContext (tenant UUID, user UUID and Role) from the existing OIDC/membership resolution path.
- Applies transaction-local RLS context via set_tenant_context.
- Migration enables and forces RLS on both tables; policies scope all reads and writes to the active tenant.
- Auditor role is read-only and cannot reserve external AI requests.
- User-supplied tenant identifiers are not accepted as authorization evidence.

## Operational behavior
- Reservations expire after 15 minutes to recover abandoned requests.
- Usage rows are retained for 30-day budget calculations; request-rate windows are rolling and configurable.
- Unknown provider token usage charges the original estimate.
- Advisory lock serializes concurrent reservations per tenant across PostgreSQL connections and app replicas.
- Database/migration errors fail closed before provider requests.
- The migration is staged only. It has not been applied to Neon or Production.
- Runtime database role needs SELECT/INSERT/UPDATE privileges on the two tables; verify least-privilege grants during deployment review.

## Deployment prerequisites
1. Review and apply `migrations/20261205_005_ai_budget_ledger.sql` through the approved migration process.
2. Grant only the required table privileges to the runtime role.
3. Deploy application code and confirm tenant RLS tests using the actual non-BYPASSRLS runtime role.
4. Validate concurrent reservations from multiple workers against a temporary Neon branch before enabling external AI.
5. Keep the existing provider feature flag disabled until all checks pass.

No API keys, provider prices, or production environment variables are changed by this PR.
