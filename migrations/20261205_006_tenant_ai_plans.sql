-- Per-organization AI plans and quotas. Staged for review; do not apply automatically.
CREATE TABLE IF NOT EXISTS public.sf_tenant_ai_plans (
    tenant_id UUID PRIMARY KEY REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    plan_code TEXT NOT NULL CHECK (plan_code IN ('pilot','team','enterprise','custom')),
    max_requests INTEGER NOT NULL CHECK (max_requests BETWEEN 1 AND 10000),
    window_seconds INTEGER NOT NULL CHECK (window_seconds BETWEEN 60 AND 86400),
    token_budget_30d INTEGER NOT NULL CHECK (token_budget_30d BETWEEN 1 AND 100000000),
    max_concurrent INTEGER NOT NULL CHECK (max_concurrent BETWEEN 1 AND 100),
    external_ai_enabled BOOLEAN NOT NULL DEFAULT false,
    allowed_models JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
        jsonb_typeof(allowed_models) = 'array'
        AND jsonb_array_length(allowed_models) <= 20
    ),
    updated_by UUID NOT NULL REFERENCES public.sf_users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_ai_plan_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    actor_user_id UUID NOT NULL REFERENCES public.sf_users(id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL CHECK (event_type = 'plan_updated'),
    plan_code TEXT NOT NULL,
    policy_snapshot JSONB NOT NULL CHECK (jsonb_typeof(policy_snapshot) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sf_tenant_ai_plan_events_tenant_time_idx
    ON public.sf_tenant_ai_plan_events(tenant_id, created_at DESC);
ALTER TABLE public.sf_tenant_ai_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_ai_plans FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_ai_plan_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_ai_plan_events FORCE ROW LEVEL SECURITY;
CREATE POLICY sf_ai_plan_tenant_select ON public.sf_tenant_ai_plans
    FOR SELECT USING (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst')
    );
CREATE POLICY sf_ai_plan_owner_insert ON public.sf_tenant_ai_plans
    FOR INSERT WITH CHECK (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner'
        AND updated_by::text = current_setting('app.user_id', true)
    );
CREATE POLICY sf_ai_plan_owner_update ON public.sf_tenant_ai_plans
    FOR UPDATE USING (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner'
    ) WITH CHECK (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner'
        AND updated_by::text = current_setting('app.user_id', true)
    );
CREATE POLICY sf_ai_plan_event_tenant_select ON public.sf_tenant_ai_plan_events
    FOR SELECT USING (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst')
    );
CREATE POLICY sf_ai_plan_event_owner_insert ON public.sf_tenant_ai_plan_events
    FOR INSERT WITH CHECK (
        tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner'
        AND actor_user_id::text = current_setting('app.user_id', true)
    );
