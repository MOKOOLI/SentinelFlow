# Tenant invitations

## Create

Call `create_invitation` only after `load_tenant_context` has established the current transaction's tenant/user/role context and the caller has been authorized for member management. Only Admin, Auditor, and Analyst can be invited; Owner is never assignable by invitation. Expiry is limited to 1–336 hours (default 72).

The function generates a cryptographically random bearer token, stores only its SHA-256 digest, and records a minimized `member_invited` security event. The raw token is returned once to the caller. Never log it or store it in Streamlit session state. Deliver it only over a configured secure email provider or an explicitly protected admin channel.

## Accept

The OIDC adapter must verify the ID token and `email_verified=true`; pass only the verified subject and email to `accept_invitation`. The provisioned SentinelFlow account email must match. Acceptance locks the invitation row, rejects expired/used tokens, marks the invitation accepted, creates the active membership, and records an audit event. All operations must commit or roll back together.

Apply migration `20261205_002_invitation_acceptance.sql` before enabling acceptance. It adds the accepted-user binding and invitee-scoped RLS policies. Validate policies with the actual non-SUPERUSER, non-BYPASSRLS runtime role on a temporary Neon branch before applying to production.

## Not included yet

- No outbound email delivery is wired; no SMTP/provider credentials are configured.
- No admin UI or public acceptance page is enabled by this service-layer PR.
- Users must already be provisioned in `sf_users`; this does not auto-create accounts.
- The caller is responsible for a single transaction and rollback on any error. The invitation token must be sent in a URL fragment or otherwise protected from access logs and referrer leakage.
