-- Shared, tenant-isolated AI budget ledger.
-- Apply only after review and after confirming the runtime role has table privileges.
-- This migration is intentionally not executed by the application.
CREATE TABLE IF NOT EXISTS public.sf_ai_budget_reservations (
    reservation_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    reserved_tokens INTEGER NOT NULL CHECK (reserved_tokens > 0),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','settled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    settled_at TIMESTAMPTZ,
    CHECK (expires_at > created_at),
    CHECK ((status = 'pending' AND settled_at IS NULL) OR (status = 'settled' AND settled_at IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS public.sf_ai_budget_usage (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    reservation_id UUID NOT NULL UNIQUE REFERENCES public.sf_ai_budget_reservations(reservation_id) ON DELETE RESTRICT,
    token_count INTEGER NOT NULL CHECK (token_count >= 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sf_ai_budget_reservations_tenant_pending_idx
    ON public.sf_ai_budget_reservations(tenant_id, created_at)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS sf_ai_budget_usage_tenant_time_idx
    ON public.sf_ai_budget_usage(tenant_id, occurred_at DESC);
ALTER TABLE public.sf_ai_budget_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_ai_budget_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_ai_budget_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_ai_budget_usage FORCE ROW LEVEL SECURITY;
CREATE POLICY sf_ai_budget_reservations_tenant_select
    ON public.sf_ai_budget_reservations FOR SELECT
    USING (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst'));
CREATE POLICY sf_ai_budget_reservations_tenant_insert
    ON public.sf_ai_budget_reservations FOR INSERT
    WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','analyst'));
CREATE POLICY sf_ai_budget_reservations_tenant_update
    ON public.sf_ai_budget_reservations FOR UPDATE
    USING (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','analyst'))
    WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','analyst'));
CREATE POLICY sf_ai_budget_usage_tenant_select
    ON public.sf_ai_budget_usage FOR SELECT
    USING (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','auditor','analyst'));
CREATE POLICY sf_ai_budget_usage_tenant_insert
    ON public.sf_ai_budget_usage FOR INSERT
    WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true)
       AND current_setting('app.role', true) IN ('owner','admin','analyst'));
