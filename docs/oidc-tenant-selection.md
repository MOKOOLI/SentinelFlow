# OIDC tenant selection

This layer runs after the OIDC adapter has validated the identity-provider session.

- The application resolves the verified provider subject to an existing `sf_users` row.
- It lists only active memberships visible to that user under the non-BYPASSRLS runtime role.
- Each organization name is read only after setting that membership's transaction-local tenant context.
- The selected tenant is revalidated with `load_tenant_context`; browser state never supplies a trusted user ID or role.
- Missing provisioning, missing memberships, unknown roles, and unavailable organizations fail closed.

## Current pilot boundary

This change adds organization discovery and selection for provisioned users. It does not create user accounts, accept invitations, or import customer records. The existing support workspace remains a synthetic demonstration. Tenant-owned queries must open a database transaction, call `load_tenant_context` using the verified IdP subject and selected tenant ID, and execute every protected query in that same transaction. Do not treat a Streamlit session variable as durable authorization.

The current Neon membership tables are not automatically populated by Google sign-in. An administrator-controlled provisioning/invitation flow is still required before an identity can see an organization.
