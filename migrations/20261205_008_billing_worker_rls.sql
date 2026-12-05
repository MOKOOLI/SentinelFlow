-- Dedicated Stripe webhook worker boundary.
-- The worker role is NOLOGIN and NOBYPASSRLS. Provision a separate login
-- principal and grant membership only to the webhook service.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sf_billing_worker') THEN
        EXECUTE 'CREATE ROLE sf_billing_worker NOLOGIN NOBYPASSRLS';
    END IF;
END
$$;

ALTER ROLE sf_billing_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO sf_billing_worker;

-- Billing accounts: worker can resolve Stripe customer -> tenant and attach
-- a previously-unmapped customer during the verified checkout flow.
GRANT SELECT (tenant_id, provider_code, provider_customer_ref)
    ON public.sf_tenant_billing_accounts TO sf_billing_worker;
GRANT UPDATE (provider_customer_ref, updated_at)
    ON public.sf_tenant_billing_accounts TO sf_billing_worker;
CREATE POLICY sf_billing_worker_account_select
    ON public.sf_tenant_billing_accounts FOR SELECT TO sf_billing_worker
    USING (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_account_update
    ON public.sf_tenant_billing_accounts FOR UPDATE TO sf_billing_worker
    USING (provider_code = 'stripe')
    WITH CHECK (provider_code = 'stripe');

-- Subscription state: no delete and no access to Paddle/manual rows.
GRANT SELECT (tenant_id, provider_code, plan_code)
    ON public.sf_tenant_subscriptions TO sf_billing_worker;
GRANT INSERT (tenant_id, provider_code, provider_subscription_ref, plan_code, status)
    ON public.sf_tenant_subscriptions TO sf_billing_worker;
GRANT UPDATE (provider_subscription_ref, plan_code, status, updated_at)
    ON public.sf_tenant_subscriptions TO sf_billing_worker;
CREATE POLICY sf_billing_worker_subscription_select
    ON public.sf_tenant_subscriptions FOR SELECT TO sf_billing_worker
    USING (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_subscription_insert
    ON public.sf_tenant_subscriptions FOR INSERT TO sf_billing_worker
    WITH CHECK (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_subscription_update
    ON public.sf_tenant_subscriptions FOR UPDATE TO sf_billing_worker
    USING (provider_code = 'stripe')
    WITH CHECK (provider_code = 'stripe');

-- Invoice ledger: access is limited to Stripe rows and the exact columns used
-- by the event processor. Cross-tenant invoice-reference conflicts are rejected
-- by the worker's conditional upsert.
GRANT SELECT (tenant_id, provider_code, provider_invoice_ref)
    ON public.sf_billing_invoices TO sf_billing_worker;
GRANT INSERT (
    tenant_id, provider_code, provider_invoice_ref, invoice_number, status,
    currency, amount_due_minor, amount_paid_minor, hosted_invoice_url, invoice_pdf_url
) ON public.sf_billing_invoices TO sf_billing_worker;
GRANT UPDATE (
    invoice_number, status, currency, amount_due_minor, amount_paid_minor,
    hosted_invoice_url, invoice_pdf_url
) ON public.sf_billing_invoices TO sf_billing_worker;
CREATE POLICY sf_billing_worker_invoice_select
    ON public.sf_billing_invoices FOR SELECT TO sf_billing_worker
    USING (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_invoice_insert
    ON public.sf_billing_invoices FOR INSERT TO sf_billing_worker
    WITH CHECK (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_invoice_update
    ON public.sf_billing_invoices FOR UPDATE TO sf_billing_worker
    USING (provider_code = 'stripe')
    WITH CHECK (provider_code = 'stripe');

-- Receipt ledger: provider-scoped idempotency metadata only; no raw payloads.
GRANT SELECT (id, provider_code, provider_event_ref, payload_sha256, processing_status)
    ON public.sf_billing_webhook_receipts TO sf_billing_worker;
GRANT INSERT (provider_code, provider_event_ref, payload_sha256, processing_status)
    ON public.sf_billing_webhook_receipts TO sf_billing_worker;
GRANT UPDATE (processing_status, processed_at)
    ON public.sf_billing_webhook_receipts TO sf_billing_worker;
CREATE POLICY sf_billing_worker_receipt_select
    ON public.sf_billing_webhook_receipts FOR SELECT TO sf_billing_worker
    USING (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_receipt_insert
    ON public.sf_billing_webhook_receipts FOR INSERT TO sf_billing_worker
    WITH CHECK (provider_code = 'stripe');
CREATE POLICY sf_billing_worker_receipt_update
    ON public.sf_billing_webhook_receipts FOR UPDATE TO sf_billing_worker
    USING (provider_code = 'stripe')
    WITH CHECK (provider_code = 'stripe');

-- Deliberately no DELETE/TRUNCATE, no BYPASSRLS, no table ownership, and no
-- grants to the ordinary sf_tenant_runtime application role.
