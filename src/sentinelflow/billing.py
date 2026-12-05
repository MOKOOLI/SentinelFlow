"""Read-only tenant billing queries and display-safe billing primitives."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContext
from sentinelflow.tenant_db import set_tenant_context


class BillingAccessError(PermissionError):
    """Raised when a caller cannot access tenant billing information."""


@dataclass(frozen=True, slots=True)
class BillingSnapshot:
    provider_code: str | None
    billing_email: str | None
    plan_code: str | None
    status: str
    currency: str | None
    amount_minor: int | None
    interval_unit: str | None
    current_period_start: datetime | None
    current_period_end: datetime | None
    cancel_at_period_end: bool
    canceled_at: datetime | None
    trial_ends_at: datetime | None


@dataclass(frozen=True, slots=True)
class BillingInvoice:
    invoice_number: str | None
    status: str
    currency: str
    amount_due_minor: int
    amount_paid_minor: int
    hosted_invoice_url: str | None
    invoice_pdf_url: str | None
    issued_at: datetime | None
    due_at: datetime | None
    paid_at: datetime | None


def require_billing_owner(context: TenantContext) -> None:
    if context.role != Role.OWNER:
        raise BillingAccessError("Only the organization Owner can access billing details.")


def format_minor_amount(amount_minor: int | None, currency: str | None) -> str:
    if amount_minor is None or currency is None:
        return "Not configured"
    if not isinstance(amount_minor, int) or amount_minor < 0:
        raise ValueError("Invalid invoice amount.")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isalpha():
        raise ValueError("Invalid ISO currency code.")
    amount = Decimal(amount_minor) / Decimal(100)
    return f"{amount:,.2f} {currency.upper()}"


def get_billing_snapshot(conn, context: TenantContext) -> BillingSnapshot | None:
    require_billing_owner(context)
    set_tenant_context(
        conn, user_id=context.user_id, tenant_id=context.tenant_id, role=context.role
    )
    row = conn.execute(
        """
        SELECT account.provider_code, account.billing_email,
               subscription.plan_code, subscription.status,
               subscription.currency, subscription.amount_minor,
               subscription.interval_unit, subscription.current_period_start,
               subscription.current_period_end, subscription.cancel_at_period_end,
               subscription.canceled_at, subscription.trial_ends_at
        FROM public.sf_tenant_billing_accounts AS account
        LEFT JOIN public.sf_tenant_subscriptions AS subscription
          ON subscription.tenant_id = account.tenant_id
        WHERE account.tenant_id = %s
        """,
        (context.tenant_id,),
    ).fetchone()
    if not row:
        return None
    return BillingSnapshot(
        provider_code=row[0], billing_email=row[1], plan_code=row[2],
        status=row[3] or "not_configured", currency=row[4],
        amount_minor=int(row[5]) if row[5] is not None else None,
        interval_unit=row[6], current_period_start=row[7],
        current_period_end=row[8], cancel_at_period_end=bool(row[9]),
        canceled_at=row[10], trial_ends_at=row[11],
    )


def list_billing_invoices(
    conn, context: TenantContext, *, limit: int = 50
) -> list[BillingInvoice]:
    require_billing_owner(context)
    set_tenant_context(
        conn, user_id=context.user_id, tenant_id=context.tenant_id, role=context.role
    )
    rows = conn.execute(
        """
        SELECT invoice_number, status, currency, amount_due_minor,
               amount_paid_minor, hosted_invoice_url, invoice_pdf_url,
               issued_at, due_at, paid_at
        FROM public.sf_billing_invoices
        WHERE tenant_id = %s
        ORDER BY issued_at DESC NULLS LAST, created_at DESC
        LIMIT %s
        """,
        (context.tenant_id, max(1, min(int(limit), 100))),
    ).fetchall()
    return [
        BillingInvoice(
            invoice_number=row[0], status=row[1], currency=row[2],
            amount_due_minor=int(row[3]), amount_paid_minor=int(row[4]),
            hosted_invoice_url=row[5], invoice_pdf_url=row[6],
            issued_at=row[7], due_at=row[8], paid_at=row[9],
        )
        for row in rows
    ]
