# Enterprise tenant isolation and RBAC foundation

## Roles

| Role | Scope |
| --- | --- |
| Owner | All workspace permissions, including billing and membership administration |
| Admin | Operational configuration and membership administration; no billing ownership |
| Auditor | Read-only dashboard and audit access, including approved audit export |
| Analyst | Dashboard, ticket analysis/triage, and audit viewing; no membership/settings administration |

The policy is implemented in `src/sentinelflow/tenant_access.py`. Authorization requires a trusted authenticated user ID, an active tenant selected from validated membership context, and (for tenant-owned resources) the resource tenant ID. Missing, inactive, duplicate, unknown-role, or cross-tenant contexts are denied.

## Important deployment boundary

This is a policy engine, not an authentication system. It does not issue sessions, verify tokens, invite users, or persist memberships. The caller must derive the authenticated user ID from a verified identity-provider token and load membership records from a trusted database. Never accept user_id, role, or tenant_id from an untrusted browser form as proof of identity or authorization.

The existing workspace-scoped persistence module uses a deployment environment variable and explicitly is not a substitute for authenticated tenant isolation. Do not expose multi-tenant production access until tenant membership is persisted, every tenant-owned query is scoped, and PostgreSQL row-level security or equivalent database enforcement is enabled.

## Recommended next integration gates

1. Integrate a verified OIDC provider and map immutable subject IDs to internal users.
2. Add tenants and tenant_memberships tables with unique (tenant_id, user_id) membership.
3. Enforce tenant_id in every read/write query and use PostgreSQL RLS as defense in depth.
4. Add audited invitation, role-change, deactivation, and ownership-transfer workflows.
5. Test cross-tenant isolation at API/database level before production.
