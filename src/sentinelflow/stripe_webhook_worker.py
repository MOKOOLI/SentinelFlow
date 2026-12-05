"""Atomic, idempotent Stripe event persistence.

The caller must verify the Stripe signature before normalizing the event.
Use a dedicated billing-worker database identity; this module is not mounted
as an HTTP endpoint by itself.
"""
from __future__ import annotations

from typing import Any

from psycopg.errors import UniqueViolation


class StripeWebhookProcessingError(RuntimeError):
    """A verified provider event could not be safely applied."""

    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def _require_write(result, message: str) -> None:
    if result.fetchone() is None:
        raise StripeWebhookProcessingError(message)


def _tenant_for_customer(conn, customer_ref: str | None) -> str:
    if not customer_ref:
        raise StripeWebhookProcessingError("Stripe event has no customer reference.")
    rows = conn.execute(
        """
        SELECT tenant_id::text FROM public.sf_tenant_billing_accounts
        WHERE provider_code = 'stripe' AND provider_customer_ref = %s
        FOR UPDATE
        """,
        (customer_ref,),
    ).fetchall()
    if len(rows) != 1:
        raise StripeWebhookProcessingError("Stripe customer is not mapped to exactly one billing account.")
    return str(rows[0][0])


def _write_subscription(conn, tenant_id: str, subscription_ref: str, plan_code: str, status: str | None = None) -> None:
    """Write a Stripe subscription using only column-scoped UPDATE grants."""
    existing = conn.execute(
        """
        SELECT provider_code FROM public.sf_tenant_subscriptions
        WHERE tenant_id = %s::uuid FOR UPDATE
        """,
        (tenant_id,),
    ).fetchone()
    if existing is None:
        conn.execute(
            """
            INSERT INTO public.sf_tenant_subscriptions
                (tenant_id, provider_code, provider_subscription_ref, plan_code, status)
            VALUES (%s::uuid, 'stripe', %s, %s, %s)
            """,
            (tenant_id, subscription_ref, plan_code, status or "incomplete"),
        )
        return
    if existing[0] != "stripe":
        raise StripeWebhookProcessingError("A non-Stripe subscription already occupies this tenant billing slot.")
    if status is None:
        updated = conn.execute(
            """
            UPDATE public.sf_tenant_subscriptions
            SET provider_subscription_ref = %s, plan_code = %s, updated_at = now()
            WHERE tenant_id = %s::uuid AND provider_code = 'stripe'
            RETURNING tenant_id
            """,
            (subscription_ref, plan_code, tenant_id),
        )
    else:
        updated = conn.execute(
            """
            UPDATE public.sf_tenant_subscriptions
            SET provider_subscription_ref = %s, plan_code = %s, status = %s, updated_at = now()
            WHERE tenant_id = %s::uuid AND provider_code = 'stripe'
            RETURNING tenant_id
            """,
            (subscription_ref, plan_code, status, tenant_id),
        )
    _require_write(updated, "Stripe subscription changed during event processing.")


def _apply_checkout_completed(conn, event: dict[str, Any]) -> None:
    tenant_id, customer_ref = event.get("tenant_ref"), event.get("customer_ref")
    subscription_ref, plan_code = event.get("subscription_ref"), event.get("plan_code")
    if not all(isinstance(value, str) and value for value in (tenant_id, customer_ref, subscription_ref)):
        raise StripeWebhookProcessingError("Checkout event is missing required references.")
    if plan_code not in {"pilot", "team", "enterprise", "custom"}:
        raise StripeWebhookProcessingError("Checkout event has no valid server-owned plan code.")
    row = conn.execute(
        """
        SELECT provider_customer_ref FROM public.sf_tenant_billing_accounts
        WHERE tenant_id = %s::uuid AND provider_code = 'stripe' FOR UPDATE
        """,
        (tenant_id,),
    ).fetchone()
    if row is None:
        raise StripeWebhookProcessingError("Checkout tenant has no Stripe billing account.")
    if row[0] and row[0] != customer_ref:
        raise StripeWebhookProcessingError("Stripe customer does not match the tenant's existing billing account.")
    updated = conn.execute(
        """
        UPDATE public.sf_tenant_billing_accounts
        SET provider_customer_ref = %s, updated_at = now()
        WHERE tenant_id = %s::uuid AND provider_code = 'stripe'
          AND (provider_customer_ref IS NULL OR provider_customer_ref = %s)
        RETURNING tenant_id
        """,
        (customer_ref, tenant_id, customer_ref),
    )
    _require_write(updated, "Stripe customer mapping changed during checkout processing.")
    _write_subscription(conn, tenant_id, subscription_ref, plan_code)


def _apply_subscription_event(conn, event: dict[str, Any]) -> None:
    tenant_id = _tenant_for_customer(conn, event.get("customer_ref"))
    subscription_ref, status = event.get("subscription_ref"), event.get("subscription_status")
    plan_code = event.get("plan_code")
    if not isinstance(subscription_ref, str) or not subscription_ref:
        raise StripeWebhookProcessingError("Subscription event has no provider reference.")
    if status not in {"trialing", "active", "past_due", "paused", "canceled", "incomplete", "unpaid"}:
        raise StripeWebhookProcessingError("Subscription event has an invalid lifecycle state.")
    existing = conn.execute(
        """
        SELECT plan_code FROM public.sf_tenant_subscriptions
        WHERE tenant_id = %s::uuid AND provider_code = 'stripe' FOR UPDATE
        """,
        (tenant_id,),
    ).fetchone()
    if plan_code is None and existing:
        plan_code = existing[0]
    if plan_code not in {"pilot", "team", "enterprise", "custom"}:
        raise StripeWebhookProcessingError("Subscription has no valid plan mapping; refusing to create an unpriced subscription.")
    _write_subscription(conn, tenant_id, subscription_ref, plan_code, status)


def _apply_invoice_event(conn, event: dict[str, Any]) -> None:
    tenant_id = _tenant_for_customer(conn, event.get("customer_ref"))
    invoice_ref, status = event.get("invoice_ref"), event.get("invoice_status")
    currency = event.get("currency")
    due, paid = event.get("amount_due_minor"), event.get("amount_paid_minor")
    if (
        not isinstance(invoice_ref, str) or not invoice_ref or status not in {"open", "paid"}
        or not isinstance(currency, str) or len(currency) != 3 or currency != currency.upper()
        or not currency.isalpha()
        or not isinstance(due, int) or isinstance(due, bool) or due < 0
        or not isinstance(paid, int) or isinstance(paid, bool) or paid < 0
    ):
        raise StripeWebhookProcessingError("Invoice event contains invalid billing values.")
    existing = conn.execute(
        """
        SELECT tenant_id::text FROM public.sf_billing_invoices
        WHERE provider_code = 'stripe' AND provider_invoice_ref = %s
        FOR UPDATE
        """,
        (invoice_ref,),
    ).fetchone()
    values = (
        event.get("invoice_number"), status, currency, due, paid,
        event.get("hosted_invoice_url"), event.get("invoice_pdf_url"),
    )
    if existing is None:
        conn.execute(
            """
            INSERT INTO public.sf_billing_invoices
                (tenant_id, provider_code, provider_invoice_ref, invoice_number, status,
                 currency, amount_due_minor, amount_paid_minor, hosted_invoice_url, invoice_pdf_url)
            VALUES (%s::uuid, 'stripe', %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (tenant_id, invoice_ref, *values),
        )
        return
    if str(existing[0]) != tenant_id:
        raise StripeWebhookProcessingError("This Stripe invoice reference is already owned by a different tenant.")
    updated = conn.execute(
        """
        UPDATE public.sf_billing_invoices
        SET invoice_number = %s, status = %s, currency = %s, amount_due_minor = %s,
            amount_paid_minor = %s, hosted_invoice_url = %s, invoice_pdf_url = %s
        WHERE provider_code = 'stripe' AND provider_invoice_ref = %s
          AND tenant_id = %s::uuid
        RETURNING tenant_id
        """,
        (*values, invoice_ref, tenant_id),
    )
    _require_write(updated, "Stripe invoice changed during event processing.")


def _apply_event(conn, event: dict[str, Any]) -> None:
    event_type = event.get("event_type")
    if event_type == "checkout.session.completed":
        _apply_checkout_completed(conn, event)
    elif isinstance(event_type, str) and event_type.startswith("customer.subscription."):
        _apply_subscription_event(conn, event)
    elif event_type in {"invoice.paid", "invoice.payment_failed"}:
        _apply_invoice_event(conn, event)
    else:
        raise StripeWebhookProcessingError("Stripe event type is not supported by the billing worker.")


def process_verified_stripe_event(conn, event: dict[str, Any]) -> str:
    """Claim, apply and mark a verified event in one PostgreSQL transaction."""
    event_id, digest = event.get("event_id"), event.get("payload_sha256")
    if (
        not isinstance(event_id, str) or not event_id.startswith("evt_")
        or not isinstance(digest, str) or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise StripeWebhookProcessingError("Event receipt identity is invalid.")
    try:
        with conn.transaction():
            inserted = conn.execute(
                """
                INSERT INTO public.sf_billing_webhook_receipts
                    (provider_code, provider_event_ref, payload_sha256, processing_status)
                VALUES ('stripe', %s, %s, 'received')
                ON CONFLICT (provider_code, provider_event_ref) DO NOTHING
                RETURNING id
                """,
                (event_id, digest),
            ).fetchone()
            if inserted is None:
                existing = conn.execute(
                    """
                    SELECT payload_sha256, processing_status
                    FROM public.sf_billing_webhook_receipts
                    WHERE provider_code = 'stripe' AND provider_event_ref = %s
                    FOR UPDATE
                    """,
                    (event_id,),
                ).fetchone()
                if existing is None or existing[0] != digest:
                    raise StripeWebhookProcessingError("Stripe event ID was replayed with a different payload digest.")
                if existing[1] == "processed":
                    return "duplicate"
                if existing[1] == "rejected":
                    raise StripeWebhookProcessingError("This Stripe event was previously rejected.")
                conn.execute(
                    """
                    UPDATE public.sf_billing_webhook_receipts
                    SET processing_status = 'received', processed_at = NULL
                    WHERE provider_code = 'stripe' AND provider_event_ref = %s
                    """,
                    (event_id,),
                )
            _apply_event(conn, event)
            conn.execute(
                """
                UPDATE public.sf_billing_webhook_receipts
                SET processing_status = 'processed', processed_at = now()
                WHERE provider_code = 'stripe' AND provider_event_ref = %s
                """,
                (event_id,),
            )
        return "processed"
    except StripeWebhookProcessingError:
        raise
    except UniqueViolation as exc:
        # A unique-key collision (for example, another provider already owns
        # the tenant subscription slot) cannot be repaired by retrying.
        raise StripeWebhookProcessingError(
            "A billing reference conflicts with an existing provider-owned record."
        ) from exc
    except Exception as exc:
        # Database/network/availability failures are safe to retry. Preserve
        # the cause for private telemetry, never for the public HTTP response.
        raise StripeWebhookProcessingError(
            "Stripe event processing failed; transaction was rolled back.",
            retryable=True,
        ) from exc
