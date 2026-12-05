-- SentinelFlow enterprise tenant schema and PostgreSQL row-level security.
-- Apply only after deploying a non-BYPASSRLS application database role.
CREATE TABLE IF NOT EXISTS public.sf_organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'),
    display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 2 AND 160),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sf_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    idp_subject TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_memberships (
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    user_id UUID NOT NULL REFERENCES public.sf_users(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('owner','admin','auditor','analyst')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','invited','suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','auditor','analyst')),
    token_digest TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES public.sf_users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_resources (
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('report','certificate')),
    resource_id TEXT NOT NULL,
    sensitivity TEXT NOT NULL DEFAULT 'internal' CHECK (sensitivity IN ('internal','confidential','restricted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, resource_type, resource_id)
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    actor_user_id UUID REFERENCES public.sf_users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('member_invited','member_role_changed','member_suspended','member_reactivated','invitation_accepted','resource_access_denied','settings_changed')),
    target_type TEXT,
    target_ref TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sf_memberships_user_status_idx ON public.sf_tenant_memberships(user_id, status);
CREATE INDEX IF NOT EXISTS sf_invitations_tenant_expiry_idx ON public.sf_tenant_invitations(tenant_id, expires_at);
CREATE INDEX IF NOT EXISTS sf_resources_tenant_type_idx ON public.sf_tenant_resources(tenant_id, resource_type);
CREATE INDEX IF NOT EXISTS sf_security_events_tenant_created_idx ON public.sf_tenant_security_events(tenant_id, created_at DESC);
ALTER TABLE public.sf_organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_users FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_invitations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_resources FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_security_events FORCE ROW LEVEL SECURITY;
CREATE POLICY sf_org_tenant_select ON public.sf_organizations FOR SELECT USING (id::text = current_setting('app.tenant_id', true));
CREATE POLICY sf_org_tenant_update ON public.sf_organizations FOR UPDATE USING (id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin')) WITH CHECK (id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin'));
CREATE POLICY sf_org_tenant_insert ON public.sf_organizations FOR INSERT WITH CHECK (id::text = current_setting('app.tenant_id', true));
CREATE POLICY sf_user_self_select ON public.sf_users FOR SELECT USING (id::text = current_setting('app.user_id', true));
CREATE POLICY sf_user_subject_select ON public.sf_users FOR SELECT USING (idp_subject = current_setting('app.idp_subject', true));
CREATE POLICY sf_user_self_update ON public.sf_users FOR UPDATE USING (id::text = current_setting('app.user_id', true)) WITH CHECK (id::text = current_setting('app.user_id', true));
CREATE POLICY sf_user_self_insert ON public.sf_users FOR INSERT WITH CHECK (id::text = current_setting('app.user_id', true));
CREATE POLICY sf_membership_scope_select ON public.sf_tenant_memberships FOR SELECT USING (user_id::text = current_setting('app.user_id', true) OR (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin')));
CREATE POLICY sf_membership_admin_insert ON public.sf_tenant_memberships FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin') AND (current_setting('app.role', true) = 'owner' OR role <> 'owner'));
CREATE POLICY sf_membership_admin_update ON public.sf_tenant_memberships FOR UPDATE USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin')) WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin') AND (current_setting('app.role', true) = 'owner' OR role <> 'owner'));
CREATE POLICY sf_invitation_admin_select ON public.sf_tenant_invitations FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin'));
CREATE POLICY sf_invitation_admin_insert ON public.sf_tenant_invitations FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin'));
CREATE POLICY sf_invitation_admin_update ON public.sf_tenant_invitations FOR UPDATE USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin')) WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin'));
CREATE POLICY sf_resource_tenant_select ON public.sf_tenant_resources FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true));
CREATE POLICY sf_resource_tenant_insert ON public.sf_tenant_resources FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','analyst'));
CREATE POLICY sf_security_event_tenant_select ON public.sf_tenant_security_events FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst'));
CREATE POLICY sf_security_event_tenant_insert ON public.sf_tenant_security_events FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND (actor_user_id IS NULL OR actor_user_id::text = current_setting('app.user_id', true)));
