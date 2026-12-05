from contextlib import contextmanager

import pytest

from sentinelflow.stripe_webhook_worker import (
    StripeWebhookProcessingError,
    process_verified_stripe_event,
)

TENANT = "6a1a0b7a-6b7c-4c54-a4b5-c2b43f4a91d2"
DIGEST = "a" * 64


class Result:
    def __init__(self, row=None, rows=None):
        self.row, self.rows = row, rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, receipt_insert=True, existing=None, account=None, subscription=None, write_result=(1,), subscription_provider="stripe", invoice_owner=None):
        self.calls = []
        self.receipt_insert, self.existing = receipt_insert, existing
        self.account, self.subscription = account, subscription
        self.write_result = write_result
        self.subscription_provider, self.invoice_owner = subscription_provider, invoice_owner
        self.committed = self.rolled_back = False

    @contextmanager
    def transaction(self):
        try:
            yield
            self.committed = True
        except Exception:
            self.rolled_back = True
            raise

    def execute(self, query, params=()):
        sql = " ".join(query.split())
        self.calls.append((sql, params))
        if "INSERT INTO public.sf_billing_webhook_receipts" in sql:
            return Result(row=(1,) if self.receipt_insert else None)
        if "SELECT payload_sha256, processing_status" in sql:
            return Result(row=self.existing)
        if "SELECT provider_customer_ref" in sql:
            return Result(row=self.account)
        if "SELECT tenant_id::text FROM public.sf_billing_invoices" in sql:
            return Result(row=(self.invoice_owner,) if self.invoice_owner else None)
        if "SELECT tenant_id::text" in sql:
            return Result(rows=[(TENANT,)] if self.account else [])
        if "SELECT plan_code" in sql:
            return Result(row=self.subscription)
        if "SELECT provider_code FROM public.sf_tenant_subscriptions" in sql:
            return Result(row=(self.subscription_provider,) if self.subscription is not None or self.subscription_provider != "stripe" else None)
        if "UPDATE public.sf_tenant_billing_accounts" in sql:
            return Result(row=(1,))
        if "INSERT INTO public.sf_tenant_subscriptions" in sql or "INSERT INTO public.sf_billing_invoices" in sql:
            return Result(row=self.write_result)
        return Result(row=(1,))


def checkout_event():
    return {
        "event_id": "evt_checkout_1", "payload_sha256": DIGEST,
        "event_type": "checkout.session.completed", "tenant_ref": TENANT,
        "customer_ref": "cus_test_1", "subscription_ref": "sub_test_1",
        "plan_code": "team",
    }


def subscription_event():
    return {
        "event_id": "evt_subscription_1", "payload_sha256": DIGEST,
        "event_type": "customer.subscription.updated", "customer_ref": "cus_test_1",
        "subscription_ref": "sub_test_1", "subscription_status": "active",
        "plan_code": "team",
    }


def test_checkout_receipt_and_subscription_share_one_transaction():
    conn = FakeConnection(account=(None,))
    assert process_verified_stripe_event(conn, checkout_event()) == "processed"
    assert conn.committed and not conn.rolled_back
    sql = [call[0] for call in conn.calls]
    assert any("INSERT INTO public.sf_tenant_subscriptions" in q for q in sql)
    assert any("processing_status = 'processed'" in q for q in sql)


def test_same_event_id_and_digest_is_idempotent_duplicate():
    conn = FakeConnection(receipt_insert=False, existing=(DIGEST, "processed"))
    assert process_verified_stripe_event(conn, checkout_event()) == "duplicate"
    assert conn.committed
    assert len(conn.calls) == 2


def test_same_event_id_with_different_digest_is_rejected():
    conn = FakeConnection(receipt_insert=False, existing=("b" * 64, "processed"))
    with pytest.raises(StripeWebhookProcessingError, match="different payload"):
        process_verified_stripe_event(conn, checkout_event())
    assert conn.rolled_back and not conn.committed


def test_checkout_cannot_overwrite_a_different_customer_mapping():
    conn = FakeConnection(account=("cus_other",))
    with pytest.raises(StripeWebhookProcessingError, match="does not match"):
        process_verified_stripe_event(conn, checkout_event())
    assert conn.rolled_back


def test_checkout_conflicting_non_stripe_subscription_fails_closed():
    conn = FakeConnection(account=(None,), subscription_provider="paddle")
    with pytest.raises(StripeWebhookProcessingError, match="non-Stripe subscription"):
        process_verified_stripe_event(conn, checkout_event())
    assert conn.rolled_back and not conn.committed


def test_subscription_tenant_is_resolved_from_stored_customer_mapping():
    conn = FakeConnection(account=("cus_test_1",), subscription=("team",))
    assert process_verified_stripe_event(conn, subscription_event()) == "processed"
    sql = [call[0] for call in conn.calls]
    assert any("SELECT tenant_id::text" in q for q in sql)
    assert any("UPDATE public.sf_tenant_subscriptions" in q for q in sql)


def test_subscription_conflicting_non_stripe_provider_fails_closed():
    conn = FakeConnection(account=("cus_test_1",), subscription=None, subscription_provider="paddle")
    with pytest.raises(StripeWebhookProcessingError, match="non-Stripe subscription"):
        process_verified_stripe_event(conn, subscription_event())
    assert conn.rolled_back and not conn.committed


def test_subscription_without_mapping_or_plan_is_rejected():
    event = subscription_event()
    event["plan_code"] = None
    conn = FakeConnection(account=("cus_test_1",), subscription=None)
    with pytest.raises(StripeWebhookProcessingError, match="no valid plan mapping"):
        process_verified_stripe_event(conn, event)
    assert conn.rolled_back


def test_invoice_upsert_uses_mapped_tenant():
    event = {
        "event_id": "evt_invoice_1", "payload_sha256": DIGEST,
        "event_type": "invoice.paid", "customer_ref": "cus_test_1",
        "invoice_ref": "in_test_1", "invoice_status": "paid",
        "currency": "USD", "amount_due_minor": 4900, "amount_paid_minor": 4900,
    }
    conn = FakeConnection(account=("cus_test_1",))
    assert process_verified_stripe_event(conn, event) == "processed"
    assert any("INSERT INTO public.sf_billing_invoices" in call[0] for call in conn.calls)


def test_invoice_reference_owned_by_another_tenant_fails_closed():
    event = {
        "event_id": "evt_invoice_collision", "payload_sha256": DIGEST,
        "event_type": "invoice.paid", "customer_ref": "cus_test_1",
        "invoice_ref": "in_test_1", "invoice_status": "paid",
        "currency": "USD", "amount_due_minor": 4900, "amount_paid_minor": 4900,
    }
    conn = FakeConnection(account=("cus_test_1",), invoice_owner="00000000-0000-0000-0000-000000000001")
    with pytest.raises(StripeWebhookProcessingError, match="different tenant"):
        process_verified_stripe_event(conn, event)
    assert conn.rolled_back and not conn.committed


def test_invoice_amount_is_validated_before_database_write():
    event = {
        "event_id": "evt_invoice_bad", "payload_sha256": DIGEST,
        "event_type": "invoice.paid", "customer_ref": "cus_test_1",
        "invoice_ref": "in_test_1", "invoice_status": "paid",
        "currency": "USD", "amount_due_minor": -5, "amount_paid_minor": 0,
    }
    conn = FakeConnection(account=("cus_test_1",))
    with pytest.raises(StripeWebhookProcessingError, match="invalid billing values"):
        process_verified_stripe_event(conn, event)
    assert conn.rolled_back
