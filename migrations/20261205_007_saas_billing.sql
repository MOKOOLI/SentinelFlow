-- Provider-neutral SaaS billing records. No card data or provider secrets are stored.
CREATE TABLE IF NOT EXISTS public.sf_tenant_billing_accounts (
    tenant_id UUID PRIMARY KEY REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    provider_code TEXT NOT NULL CHECK (provider_code IN ('stripe','paddle','manual')),
    provider_customer_ref TEXT,
    billing_email TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sf_tenant_subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL UNIQUE REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    provider_code TEXT NOT NULL CHECK (provider_code IN ('stripe','paddle','manual')),
    provider_subscription_ref TEXT,
    plan_code TEXT NOT NULL CHECK (plan_code IN ('pilot','team','enterprise','custom')),
    status TEXT NOT NULL CHECK (status IN ('trialing','active','past_due','paused','canceled','incomplete','unpaid')),
    currency CHAR(3) CHECK (currency IS NULL OR currency ~ '^[A-Z]{3}$'),
    amount_minor BIGINT CHECK (amount_minor IS NULL OR amount_minor >= 0),
    interval_unit TEXT CHECK (interval_unit IS NULL OR interval_unit IN ('month','year')),
    current_period_start TIMESTAMPTZ,
    current_period_end TIMESTAMPTZ,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT false,
    canceled_at TIMESTAMPTZ,
    trial_ends_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (current_period_end IS NULL OR current_period_start IS NULL OR current_period_end >= current_period_start)
);
CREATE TABLE IF NOT EXISTS public.sf_billing_invoices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES public.sf_organizations(id) ON DELETE RESTRICT,
    provider_code TEXT NOT NULL CHECK (provider_code IN ('stripe','paddle','manual')),
    provider_invoice_ref TEXT NOT NULL,
    invoice_number TEXT,
    status TEXT NOT NULL CHECK (status IN ('draft','open','paid','void','uncollectible','refunded')),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    amount_due_minor BIGINT NOT NULL CHECK (amount_due_minor >= 0),
    amount_paid_minor BIGINT NOT NULL CHECK (amount_paid_minor >= 0),
    hosted_invoice_url TEXT CHECK (hosted_invoice_url IS NULL OR hosted_invoice_url ~ '^https://'),
    invoice_pdf_url TEXT CHECK (invoice_pdf_url IS NULL OR invoice_pdf_url ~ '^https://'),
    period_start TIMESTAMPTZ,
    period_end TIMESTAMPTZ,
    issued_at TIMESTAMPTZ,
    due_at TIMESTAMPTZ,
    paid_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_code, provider_invoice_ref)
);
CREATE INDEX IF NOT EXISTS sf_billing_invoices_tenant_issued_idx
    ON public.sf_billing_invoices(tenant_id, issued_at DESC NULLS LAST);
-- Store only idempotency metadata and a digest; never persist raw webhook bodies.
CREATE TABLE IF NOT EXISTS public.sf_billing_webhook_receipts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_code TEXT NOT NULL CHECK (provider_code IN ('stripe','paddle')),
    provider_event_ref TEXT NOT NULL,
    payload_sha256 CHAR(64) NOT NULL CHECK (payload_sha256 ~ '^[a-f0-9]{64}$'),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    processing_status TEXT NOT NULL CHECK (processing_status IN ('received','processed','rejected','failed')),
    UNIQUE (provider_code, provider_event_ref)
);
ALTER TABLE public.sf_tenant_billing_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_billing_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_tenant_subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_billing_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_billing_invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sf_billing_webhook_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sf_billing_webhook_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY sf_billing_account_owner_select ON public.sf_tenant_billing_accounts
    FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner');
CREATE POLICY sf_subscription_owner_select ON public.sf_tenant_subscriptions
    FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner');
CREATE POLICY sf_invoice_owner_select ON public.sf_billing_invoices
    FOR SELECT USING (tenant_id::text = current_setting('app.tenant_id', true)
        AND current_setting('app.role', true) = 'owner');
-- Intentionally no tenant-runtime policies on webhook receipts. A separate,
-- narrowly-scoped webhook worker role must process verified provider events.
