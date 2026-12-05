-- Persistent tenant-scoped risk cases and append-only review history.
-- Apply after 20261205_003_organization_admin.sql on a validated migration branch.
CREATE TABLE IF NOT EXISTS public.sf_risk_cases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    finding_key TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('high','medium')),
    risk_score SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    actor_ref TEXT NOT NULL,
    explanation TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved','false_positive')),
    assigned_to UUID REFERENCES public.sf_users(id) ON DELETE SET NULL,
    opened_by UUID REFERENCES public.sf_users(id) ON DELETE SET NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    UNIQUE (tenant_id, finding_key)
);
CREATE TABLE IF NOT EXISTS public.sf_risk_case_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    case_id UUID NOT NULL REFERENCES public.sf_risk_cases(id) ON DELETE RESTRICT,
    actor_user_id UUID REFERENCES public.sf_users(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK (action IN ('case_created','status_changed','assigned','note_added')),
    from_value TEXT,
    to_value TEXT,
    note TEXT CHECK (note IS NULL OR length(note) <= 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sf_risk_cases_tenant_status_idx ON public.sf_risk_cases(tenant_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS sf_risk_case_history_tenant_case_idx ON public.sf_risk_case_history(tenant_id, case_id, created_at DESC);
ALTER TABLE public.sf_risk_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_risk_cases FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_risk_case_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_risk_case_history FORCE ROW LEVEL SECURITY;
CREATE POLICY sf_risk_cases_tenant_select ON public.sf_risk_cases FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst'));
CREATE POLICY sf_risk_cases_tenant_insert ON public.sf_risk_cases FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor'));
CREATE POLICY sf_risk_cases_tenant_update ON public.sf_risk_cases FOR UPDATE USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor')) WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
CREATE POLICY sf_risk_history_tenant_select ON public.sf_risk_case_history FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst'));
CREATE POLICY sf_risk_history_tenant_insert ON public.sf_risk_case_history FOR INSERT WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true) AND actor_user_id::text = current_setting('app.user_id', true) AND current_setting('app.role', true) IN ('owner','admin','auditor'));
