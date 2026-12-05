# Trusted tenant context service

`sentinelflow.tenant_context.load_tenant_context` resolves an identity-provider subject into a single active tenant membership and establishes transaction-local PostgreSQL RLS context.

## Required call sequence

1. Validate the OIDC token outside this module (signature, issuer, audience, expiry, and nonce/state as applicable).
2. Begin a database transaction using the non-superuser, non-`BYPASSRLS` runtime role.
3. Pass only the verified token subject and a tenant selected from memberships the user is authorized to access.
4. Call `load_tenant_context` before any tenant-owned query in that transaction.
5. Keep all tenant queries in the same transaction. The GUC values are transaction-local and reset automatically at transaction end.

The helper fails closed for unknown users, invalid tenant UUIDs, missing/duplicate memberships, suspended memberships, and unknown roles.

## Important boundaries

- This module does not validate OIDC tokens, create sessions, or trust browser-submitted role claims.
- The tenant ID is still an input; the database membership query must prove the verified user has exactly one active membership for it.
- Do not use the legacy `sentinelflow_app` role for tenant queries. It has `BYPASSRLS`.
- Use `sf_tenant_runtime` or another audited role with `rolsuper=false` and `rolbypassrls=false`.
- Keep the helper and all protected queries in the same transaction. A connection pool must not leak transaction-local context between requests.
- This is a backend foundation only. The Streamlit UI does not yet authenticate users through OIDC or enforce organization selection.

## Tests

Unit tests cover successful context setup and fail-closed handling for missing users, missing/ambiguous membership, suspended membership, unknown roles, and invalid tenant IDs.
