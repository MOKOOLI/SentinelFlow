"""Real PostgreSQL checks for the Stripe worker RLS and grants.

Run with TEST_DATABASE_URL pointing at a disposable PostgreSQL database.
The GitHub Actions job provisions an isolated PostgreSQL service for this test.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

import connector_api

from sentinelflow.stripe_webhook_worker import process_verified_stripe_event


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="requires disposable PostgreSQL")
def test_worker_is_provider_scoped_and_can_process_verified_events(monkeypatch):
    dsn = os.environ["TEST_DATABASE_URL"]
    migration_007 = Path("migrations/20261205_007_saas_billing.sql").read_text()
    migration_008 = Path("migrations/20261205_008_billing_worker_rls.sql").read_text()

    stripe_tenant = "10000000-0000-4000-8000-000000000001"
    paddle_tenant = "20000000-0000-4000-8000-000000000002"
    manual_tenant = "30000000-0000-4000-8000-000000000003"

    with psycopg.connect(dsn, autocommit=True) as conn:
        # The CI database is disposable. These prerequisites model the existing
        # organization table that migrations 007/008 extend.
        conn.execute("CREATE TABLE public.sf_organizations (id UUID PRIMARY KEY)")
        conn.execute("CREATE TABLE public.sf_unrelated_private (secret TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO public.sf_organizations (id) VALUES (%s), (%s), (%s)",
            (stripe_tenant, paddle_tenant, manual_tenant),
        )
        conn.execute(migration_007)
        conn.execute(migration_008)

        conn.execute(
            """
            INSERT INTO public.sf_tenant_billing_accounts
                (tenant_id, provider_code, provider_customer_ref)
            VALUES (%s, 'stripe', NULL), (%s, 'paddle', 'pdl_customer_1'),
                   (%s, 'manual', 'manual_customer_1')
            """,
            (stripe_tenant, paddle_tenant, manual_tenant),
        )
        conn.execute(
            """
            INSERT INTO public.sf_tenant_subscriptions
                (tenant_id, provider_code, provider_subscription_ref, plan_code, status)
            VALUES (%s, 'paddle', 'pdl_sub_1', 'team', 'active'),
                   (%s, 'manual', 'manual_sub_1', 'pilot', 'active')
            """,
            (paddle_tenant, manual_tenant),
        )
        conn.execute(
            """
            INSERT INTO public.sf_billing_invoices
                (tenant_id, provider_code, provider_invoice_ref, status, currency,
                 amount_due_minor, amount_paid_minor)
            VALUES (%s, 'paddle', 'pdl_invoice_1', 'paid', 'USD', 1000, 1000),
                   (%s, 'manual', 'manual_invoice_1', 'open', 'EUR', 2000, 0)
            """,
            (paddle_tenant, manual_tenant),
        )
        conn.execute(
            """
            INSERT INTO public.sf_billing_webhook_receipts
                (provider_code, provider_event_ref, payload_sha256, processing_status)
            VALUES ('paddle', 'evt_paddle_1', %s, 'processed')
            """,
            ("b" * 64,),
        )

        conn.execute("SET ROLE sf_billing_worker")
        for table in (
            "sf_tenant_billing_accounts",
            "sf_tenant_subscriptions",
            "sf_billing_invoices",
        ):
            rows = conn.execute(
                f"SELECT provider_code FROM public.{table} ORDER BY provider_code"
            ).fetchall()
            assert all(row[0] == "stripe" for row in rows), (table, rows)

        receipt_rows = conn.execute(
            "SELECT provider_code FROM public.sf_billing_webhook_receipts"
        ).fetchall()
        assert receipt_rows == [("stripe",)] or receipt_rows == []

        # SELECT FOR UPDATE and the narrow UPDATE grant are both exercised by
        # the same event processor used by the webhook worker.
        checkout = {
            "event_id": "evt_checkout_integration",
            "payload_sha256": "a" * 64,
            "event_type": "checkout.session.completed",
            "tenant_ref": stripe_tenant,
            "customer_ref": "cus_integration_1",
            "subscription_ref": "sub_integration_1",
            "plan_code": "team",
        }
        assert process_verified_stripe_event(conn, checkout) == "processed"

        invoice = {
            "event_id": "evt_invoice_integration",
            "payload_sha256": "c" * 64,
            "event_type": "invoice.paid",
            "customer_ref": "cus_integration_1",
            "invoice_ref": "in_integration_1",
            "invoice_status": "paid",
            "currency": "USD",
            "amount_due_minor": 4900,
            "amount_paid_minor": 4900,
        }
        assert process_verified_stripe_event(conn, invoice) == "processed"

        assert conn.execute(
            "SELECT provider_customer_ref FROM public.sf_tenant_billing_accounts "
            "WHERE tenant_id = %s",
            (stripe_tenant,),
        ).fetchone() == ("cus_integration_1",)
        assert conn.execute(
            "SELECT provider_code, plan_code FROM public.sf_tenant_subscriptions "
            "WHERE tenant_id = %s",
            (stripe_tenant,),
        ).fetchone() == ("stripe", "team")
        assert conn.execute(
            "SELECT provider_code, provider_invoice_ref FROM public.sf_billing_invoices "
            "WHERE provider_invoice_ref = 'in_integration_1'"
        ).fetchone() == ("stripe", "in_integration_1")

        # Exercise the actual HTTP ingress against PostgreSQL using the same
        # restricted worker role, not a mocked processor or database adapter.
        secret = "whsec_postgres_integration_secret"
        original_connect = psycopg.connect

        def connect_as_worker(url, **kwargs):
            worker_conn = original_connect(url, **kwargs)
            worker_conn.execute("SET ROLE sf_billing_worker")
            return worker_conn

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", secret)
        monkeypatch.setenv("BILLING_WORKER_DATABASE_URL", dsn)
        monkeypatch.setattr(connector_api.psycopg, "connect", connect_as_worker)
        try:
            http_event = {
                "id": "evt_http_postgres_integration",
                "type": "invoice.paid",
                "data": {"object": {
                    "id": "in_http_postgres_integration",
                    "customer": "cus_integration_1",
                    "currency": "usd",
                    "amount_due": 4900,
                    "amount_paid": 4900,
                }},
            }
            raw_body = json.dumps(http_event, separators=(",", ":")).encode()
            timestamp = str(int(time.time()))
            signed = timestamp.encode() + b"." + raw_body
            signature = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={timestamp},v1={signature}",
            }
            client = TestClient(connector_api.app)
            first = client.post("/v1/webhooks/stripe", content=raw_body, headers=headers)
            second = client.post("/v1/webhooks/stripe", content=raw_body, headers=headers)
            assert first.status_code == 202, first.text
            assert first.json() == {"accepted": True, "processed": True, "duplicate": False}
            assert second.status_code == 202, second.text
            assert second.json() == {"accepted": True, "processed": False, "duplicate": True}
        finally:
            monkeypatch.undo()

        conn.execute("RESET ROLE")
        assert conn.execute(
            "SELECT provider_invoice_ref, status, amount_paid_minor "
            "FROM public.sf_billing_invoices WHERE provider_invoice_ref = 'in_http_postgres_integration'"
        ).fetchone() == ("in_http_postgres_integration", "paid", 4900)
        conn.execute("SET ROLE sf_billing_worker")

        # A filtered UPDATE of Paddle rows is harmless (zero rows); an INSERT
        # attempting to create a non-Stripe row is rejected by WITH CHECK.
        changed = conn.execute(
            "UPDATE public.sf_tenant_billing_accounts "
            "SET provider_customer_ref = 'must_not_change' "
            "WHERE provider_code = 'paddle'"
        )
        assert changed.rowcount == 0

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                """
                INSERT INTO public.sf_tenant_subscriptions
                    (tenant_id, provider_code, provider_subscription_ref, plan_code, status)
                VALUES (%s, 'paddle', 'pdl_injected', 'team', 'active')
                """,
                (paddle_tenant,),
            )

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT secret FROM public.sf_unrelated_private")

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "DELETE FROM public.sf_billing_invoices WHERE provider_code = 'stripe'"
            )

        # Role attributes are part of the production security boundary.
        conn.execute("RESET ROLE")
        role = conn.execute(
            "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls FROM pg_roles "
            "WHERE rolname = 'sf_billing_worker'"
        ).fetchone()
        assert role == (False, False, False, False, False, False)
