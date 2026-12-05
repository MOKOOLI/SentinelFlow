# Organization onboarding and member lifecycle

## First organization and Owner

The onboarding page accepts only an OIDC identity with `email_verified=true`. `provision_verified_user` sets the provider subject from the validated identity and creates or updates only that subject's `sf_users` row under self-row RLS. `create_organization` then creates the organization, its first active Owner membership, and an `organization_created` audit event in the same transaction.

No Owner role is accepted from a browser form. The Owner role is created only by the organization bootstrap service or transferred by the current Owner.

## Member management

- Owners can manage Admin, Auditor, and Analyst members.
- Admins can manage only Analyst and Auditor members.
- Only the current Owner can transfer ownership.
- Ownership transfer demotes the previous Owner to Admin and promotes one active member in one transaction.
- Access revocation is represented by `status='suspended'`; membership history is retained rather than physically deleted.
- A partial unique index permits at most one active Owner per organization. A deferred constraint trigger prevents transactions from leaving an organization without an active Owner.
- All role/status changes and ownership transfers write minimized tenant security events.

## Database rollout

Apply `20261205_003_organization_admin.sql` only after migrations 001 and 002. First test it on a temporary Neon branch with the exact non-SUPERUSER, non-BYPASSRLS runtime role. The migration aborts if an organization already has multiple active Owners. Confirm that the runtime role has only the required table privileges and that the RLS policies behave as expected before applying to production.

The existing support ticket queue remains synthetic demo data. This work does not connect real CRM tickets, send customer messages, or enable invitation email delivery.
