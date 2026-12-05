from datetime import datetime, timezone

import pytest

from sentinelflow.billing import (
    BillingAccessError,
    BillingInvoice,
    BillingSnapshot,
    format_minor_amount,
    get_billing_snapshot,
    list_billing_invoices,
    require_billing_owner,
)
from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContext


TENANT = "10000000-0000-4000-8000-000000000001"
USER = "20000000-0000-4000-8000-000000000001"


class FakeConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.calls = []
    def execute(self, query, params=()):
        self.calls.append((query, params))
        matched = (
            "FROM public.sf_tenant_billing_accounts" in query
            or "FROM public.sf_billing_invoices" in query
        )
        row = self.rows.pop(0) if matched and self.rows else None
        class Result:
            def __init__(self, value):
                self.value = value
            def fetchone(self):
                return self.value
            def fetchall(self):
                return self.value or []
        return Result(row)


def test_billing_access_is_owner_only():
    for role in (Role.ADMIN, Role.AUDITOR, Role.ANALYST):
        with pytest.raises(BillingAccessError):
            require_billing_owner(TenantContext(USER, TENANT, role))
    require_billing_owner(TenantContext(USER, TENANT, Role.OWNER))


def test_currency_format_uses_minor_units():
    assert format_minor_amount(1299, "eur") == "12.99 EUR"
    assert format_minor_amount(None, None) == "Not configured"
    with pytest.raises(ValueError):
        format_minor_amount(-1, "EUR")
    with pytest.raises(ValueError):
        format_minor_amount(100, "EURO")


def test_billing_snapshot_uses_verified_tenant_scope():
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    conn = FakeConnection(rows=[("stripe", "billing@example.org", "team", "active", "EUR", 4900, "month", now, now, False, None, None)])
    context = TenantContext(USER, TENANT, Role.OWNER)
    snapshot = get_billing_snapshot(conn, context)
    assert isinstance(snapshot, BillingSnapshot)
    assert snapshot.status == "active"
    assert snapshot.amount_minor == 4900
    assert any("set_config('app.user_id'" in sql for sql, _ in conn.calls)
    assert conn.calls[-1][1] == (TENANT,)


def test_no_billing_account_is_not_misrepresented_as_free_subscription():
    conn = FakeConnection(rows=[None])
    snapshot = get_billing_snapshot(conn, TenantContext(USER, TENANT, Role.OWNER))
    assert snapshot is None


def test_invoice_list_is_bounded_and_tenant_scoped():
    conn = FakeConnection(rows=[[
        ("INV-1", "paid", "EUR", 4900, 4900, "https://billing.example/invoice", None, None, None, None)
    ]])
    invoices = list_billing_invoices(conn, TenantContext(USER, TENANT, Role.OWNER), limit=500)
    assert len(invoices) == 1
    assert isinstance(invoices[0], BillingInvoice)
    assert conn.calls[-1][1] == (TENANT, 100)
