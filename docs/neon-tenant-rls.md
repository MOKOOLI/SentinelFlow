# Neon tenant schema and row-level security

## Schema

Migration `20261205_001_enterprise_tenants.sql` creates:
- `sf_organizations`: organization workspaces.
- `sf_users`: identity-provider subject mapping.
- `sf_tenant_memberships`: tenant membership and role.
- `sf_tenant_invitations`: expiring invitation digests (never raw invitation tokens).
- `sf_tenant_resources`: tenant-scoped report/certificate ownership metadata.
- `sf_tenant_security_events`: append-only security event records.

Every tenant-owned table enables and forces PostgreSQL RLS. Policies default to no rows/no writes when transaction-local context is absent. Security events have insert/select policies only; there are no update/delete policies. Invitation roles cannot be Owner. Admins cannot grant the Owner role.

## Runtime contract

After validating an OIDC token, the backend first sets the verified subject with `set_identity_subject(conn, idp_subject=...)` and resolves the internal user row. It then loads exactly one active membership and calls `set_tenant_context(conn, user_id=..., tenant_id=..., role=...)` inside the same database transaction as its tenant queries. The helper validates UUIDs, validates the role enum, uses bound parameters, and sets transaction-local GUCs.

**Critical:** RLS is not effective when a connection uses a PostgreSQL role with SUPERUSER or BYPASSRLS. Inspection of the current Neon project showed that its existing `sentinelflow_app` role has BYPASSRLS and inherits `neon_superuser`. It must not be used for tenant-scoped runtime queries. A separate least-privilege login role with read/write grants and no BYPASSRLS must be provisioned and used by the application before claiming database-enforced tenant isolation. Keep privileged owner credentials out of the application.

Custom GUC context is trusted backend context, not authentication. Never accept tenant ID, user ID, or role from browser form fields. Keep database credentials server-side, use parameterized SQL, and do not expose a direct browser-to-database connection.

## Existing data and rollout

This migration is additive. It does not alter or delete the existing `workflow_run_audit` table or its rows. The new tables are an initial identity/tenant foundation; existing operational persistence is not automatically multi-tenant merely because these tables exist.

Before enabling real tenants:
1. Provision and verify a non-superuser, non-BYPASSRLS application role.
2. Configure the app to use that role, never the existing privileged role.
3. Integrate a verified OIDC identity provider and trusted membership lookup.
4. Add tenant predicates/context to all report, certificate, and audit queries.
5. Test cross-tenant read/write denial using the actual runtime role.
6. Review invitation token generation, email delivery, rate limits, audit retention, and owner-transfer safeguards.
