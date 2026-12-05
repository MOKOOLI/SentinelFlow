-- SentinelFlow organization onboarding and member lifecycle controls.
-- Apply after migrations 001 and 002, after testing on a temporary Neon branch.

-- Keep exactly one active Owner per organization. Abort safely if existing
-- records need reconciliation before this invariant can be installed.
DO $$
BEGIN
    IF EXISTS (
        SELECT tenant_id
        FROM public.sf_tenant_memberships
        WHERE role = 'owner' AND status = 'active'
        GROUP BY tenant_id HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'Cannot install owner invariant: multiple active owners exist';
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS sf_one_active_owner_per_tenant
ON public.sf_tenant_memberships (tenant_id)
WHERE role = 'owner' AND status = 'active';

-- Member directory requires visibility of basic user identity for active
-- tenant administrators, while ordinary members retain self-only visibility.
DROP POLICY IF EXISTS sf_user_tenant_member_select ON public.sf_users;
CREATE POLICY sf_user_tenant_member_select
ON public.sf_users FOR SELECT
USING (
    EXISTS (
        SELECT 1
        FROM public.sf_tenant_memberships membership
        WHERE membership.user_id = sf_users.id
          AND membership.tenant_id = current_setting('app.tenant_id', true)::uuid
          AND current_setting('app.role', true) IN ('owner', 'admin')
    )
);

-- Admins can manage only Analyst/Auditor memberships. Owners can manage all
-- non-owner memberships; owner changes are available only via transfer flow.
DROP POLICY IF EXISTS sf_membership_admin_insert ON public.sf_tenant_memberships;
CREATE POLICY sf_membership_admin_insert
ON public.sf_tenant_memberships FOR INSERT
WITH CHECK (
    tenant_id::text = current_setting('app.tenant_id', true)
    AND (
        current_setting('app.role', true) = 'owner'
        OR (
            current_setting('app.role', true) = 'admin'
            AND role IN ('analyst', 'auditor')
        )
    )
);

DROP POLICY IF EXISTS sf_membership_admin_update ON public.sf_tenant_memberships;
CREATE POLICY sf_membership_owner_update
ON public.sf_tenant_memberships FOR UPDATE
USING (
    tenant_id::text = current_setting('app.tenant_id', true)
    AND current_setting('app.role', true) = 'owner'
)
WITH CHECK (
    tenant_id::text = current_setting('app.tenant_id', true)
);
CREATE POLICY sf_membership_admin_update
ON public.sf_tenant_memberships FOR UPDATE
USING (
    tenant_id::text = current_setting('app.tenant_id', true)
    AND current_setting('app.role', true) = 'admin'
    AND role IN ('analyst', 'auditor')
)
WITH CHECK (
    tenant_id::text = current_setting('app.tenant_id', true)
    AND current_setting('app.role', true) = 'admin'
    AND role IN ('analyst', 'auditor')
);

-- Audit vocabulary for organization onboarding and ownership transfer.
ALTER TABLE public.sf_tenant_security_events
DROP CONSTRAINT IF EXISTS sf_tenant_security_events_event_type_check;
ALTER TABLE public.sf_tenant_security_events
ADD CONSTRAINT sf_tenant_security_events_event_type_check
CHECK (event_type IN (
    'member_invited', 'member_role_changed', 'member_suspended',
    'member_reactivated', 'invitation_accepted', 'resource_access_denied',
    'settings_changed', 'organization_created', 'owner_transferred'
));

-- Deferred guard allows an ownership transfer to demote the old owner and
-- promote the new one within one transaction, but rejects a zero-owner result.
CREATE OR REPLACE FUNCTION public.sf_require_active_tenant_owner()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    affected_tenant uuid;
    owner_count integer;
BEGIN
    affected_tenant := COALESCE(NEW.tenant_id, OLD.tenant_id);
    SELECT count(*) INTO owner_count
    FROM public.sf_tenant_memberships
    WHERE tenant_id = affected_tenant
      AND role = 'owner' AND status = 'active';
    IF owner_count < 1 THEN
        RAISE EXCEPTION 'Organization must retain at least one active Owner';
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS sf_membership_owner_guard ON public.sf_tenant_memberships;
CREATE CONSTRAINT TRIGGER sf_membership_owner_guard
AFTER UPDATE OF role, status ON public.sf_tenant_memberships
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (OLD.role = 'owner' OR NEW.role = 'owner' OR OLD.status = 'active')
EXECUTE FUNCTION public.sf_require_active_tenant_owner();

-- Invitation creators follow the same least-privilege role boundary.
DROP POLICY IF EXISTS sf_invitation_admin_insert ON public.sf_tenant_invitations;
CREATE POLICY sf_invitation_admin_insert
ON public.sf_tenant_invitations FOR INSERT
WITH CHECK (
    tenant_id::text = current_setting('app.tenant_id', true)
    AND (
        current_setting('app.role', true) = 'owner'
        OR (
            current_setting('app.role', true) = 'admin'
            AND role IN ('analyst', 'auditor')
        )
    )
);
