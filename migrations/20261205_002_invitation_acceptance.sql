-- Invitation acceptance: bind a one-time invitation to the verified user.
-- Apply after 20261205_001_enterprise_tenants.sql.
ALTER TABLE public.sf_tenant_invitations
    ADD COLUMN IF NOT EXISTS accepted_by UUID
    REFERENCES public.sf_users(id) ON DELETE RESTRICT;

-- An invitee may see only their own unaccepted, unexpired invitation after
-- the trusted OIDC adapter sets app.verified_email from an email_verified claim.
DROP POLICY IF EXISTS sf_invitation_invitee_select ON public.sf_tenant_invitations;
CREATE POLICY sf_invitation_invitee_select
ON public.sf_tenant_invitations FOR SELECT
USING (
    lower(email) = current_setting('app.verified_email', true)
    AND accepted_at IS NULL
    AND expires_at > now()
);

DROP POLICY IF EXISTS sf_invitation_invitee_update ON public.sf_tenant_invitations;
CREATE POLICY sf_invitation_invitee_update
ON public.sf_tenant_invitations FOR UPDATE
USING (
    lower(email) = current_setting('app.verified_email', true)
    AND accepted_at IS NULL
    AND expires_at > now()
)
WITH CHECK (
    lower(email) = current_setting('app.verified_email', true)
    AND accepted_at IS NOT NULL
    AND accepted_by::text = current_setting('app.user_id', true)
);

-- Membership can be inserted only for a user referenced by a just-accepted
-- invitation matching the verified email, tenant and role.
DROP POLICY IF EXISTS sf_membership_invitation_accept ON public.sf_tenant_memberships;
CREATE POLICY sf_membership_invitation_accept
ON public.sf_tenant_memberships FOR INSERT
WITH CHECK (
    user_id::text = current_setting('app.user_id', true)
    AND EXISTS (
        SELECT 1
        FROM public.sf_tenant_invitations invitation
        WHERE invitation.tenant_id = sf_tenant_memberships.tenant_id
          AND invitation.accepted_by = sf_tenant_memberships.user_id
          AND invitation.accepted_at IS NOT NULL
          AND lower(invitation.email) = current_setting('app.verified_email', true)
          AND invitation.role = sf_tenant_memberships.role
    )
);

-- Permit the invitee to prove the just-accepted invitation to the membership
-- INSERT policy; this remains scoped to the same user and verified email.
DROP POLICY IF EXISTS sf_invitation_acceptance_proof_select ON public.sf_tenant_invitations;
CREATE POLICY sf_invitation_acceptance_proof_select
ON public.sf_tenant_invitations FOR SELECT
USING (
    accepted_at IS NOT NULL
    AND accepted_by::text = current_setting('app.user_id', true)
    AND lower(email) = current_setting('app.verified_email', true)
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'sf_invitation_acceptance_pair_check'
          AND conrelid = 'public.sf_tenant_invitations'::regclass
    ) THEN
        ALTER TABLE public.sf_tenant_invitations
        ADD CONSTRAINT sf_invitation_acceptance_pair_check
        CHECK (
            (accepted_at IS NULL AND accepted_by IS NULL)
            OR (accepted_at IS NOT NULL AND accepted_by IS NOT NULL)
        );
    END IF;
END $$;
