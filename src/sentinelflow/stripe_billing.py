"""Stripe sandbox adapter primitives.

No routes are mounted here. Callers must supply an authenticated Owner context,
derive tenant/customer references server-side, and persist verified events using
the isolated billing worker role before enabling any provider workflow.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen


class StripeBillingError(RuntimeError):
    """Safe, displayable Stripe adapter error without provider response details."""


_PLAN_ENV = {
    "pilot_monthly": "SENTINELFLOW_STRIPE_PRICE_PILOT_MONTHLY",
    "team_monthly": "SENTINELFLOW_STRIPE_PRICE_TEAM_MONTHLY",
    "enterprise_monthly": "SENTINELFLOW_STRIPE_PRICE_ENTERPRISE_MONTHLY",
}
_ALLOWED_SUBSCRIPTION_STATUSES = {
    "trialing", "active", "past_due", "paused", "canceled", "incomplete", "unpaid"
}
_EVENT_TYPES = {
    "checkout.session.completed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "invoice.paid",
    "invoice.payment_failed",
}
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


@dataclass(frozen=True, slots=True)
class StripeSandboxSettings:
    secret_key: str
    webhook_secret: str
    public_app_url: str
    price_ids: dict[str, str]

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "StripeSandboxSettings":
        env = os.environ if environ is None else environ
        secret = env.get("STRIPE_SECRET_KEY", "").strip()
        webhook = env.get("STRIPE_WEBHOOK_SECRET", "").strip()
        app_url = env.get("SENTINELFLOW_PUBLIC_APP_URL", "").strip().rstrip("/")
        prices = {plan: env.get(key, "").strip() for plan, key in _PLAN_ENV.items()}
        if not secret.startswith("sk_test_"):
            raise StripeBillingError("Stripe sandbox is disabled: a test-mode secret key is required.")
        if not webhook.startswith("whsec_"):
            raise StripeBillingError("Stripe webhook signing secret is not configured.")
        parsed = urlparse(app_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise StripeBillingError("A valid HTTPS public application URL is required.")
        if any(not value or len(value) > 200 for value in prices.values()):
            raise StripeBillingError("All server-side Stripe sandbox price IDs must be configured.")
        return cls(secret, webhook, app_url, prices)


def _tenant_uuid(tenant_id: str) -> str:
    try:
        return str(uuid.UUID(tenant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise StripeBillingError("A verified tenant reference is required.") from exc


def create_sandbox_checkout_session(
    settings: StripeSandboxSettings,
    *,
    tenant_id: str,
    plan_code: str,
    billing_email: str | None = None,
    timeout_seconds: int = 10,
    opener=urlopen,
) -> dict[str, str]:
    """Create a Stripe TEST-mode subscription checkout using server-owned prices.

    Tenant ID and email must come from the verified Owner's tenant context and
    stored billing profile, never from browser-submitted identity fields.
    """
    if not settings.secret_key.startswith("sk_test_"):
        raise StripeBillingError("Stripe sandbox is disabled: a test-mode secret key is required.")
    if not settings.webhook_secret.startswith("whsec_"):
        raise StripeBillingError("Stripe webhook signing secret is not configured.")
    app_origin = urlparse(settings.public_app_url)
    if app_origin.scheme != "https" or not app_origin.netloc or app_origin.username or app_origin.password:
        raise StripeBillingError("A valid HTTPS public application URL is required.")
    tenant_ref = _tenant_uuid(tenant_id)
    if plan_code not in settings.price_ids:
        raise StripeBillingError("The requested plan is not available for sandbox checkout.")
    if billing_email is not None and (
        len(billing_email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", billing_email)
    ):
        raise StripeBillingError("The stored billing email is invalid.")

    attempt_key = str(uuid.uuid4())
    fields = {
        "mode": "subscription",
        "line_items[0][price]": settings.price_ids[plan_code],
        "line_items[0][quantity]": "1",
        "client_reference_id": tenant_ref,
        "metadata[tenant_id]": tenant_ref,
        "metadata[plan_code]": plan_code.replace("_monthly", ""),
        "subscription_data[metadata][tenant_id]": tenant_ref,
        "subscription_data[metadata][plan_code]": plan_code.replace("_monthly", ""),
        "success_url": f"{settings.public_app_url}/?billing=success&session_id={{CHECKOUT_SESSION_ID}}",
        "cancel_url": f"{settings.public_app_url}/?billing=cancelled",
    }
    if billing_email:
        fields["customer_email"] = billing_email
    import base64
    request = Request(
        "https://api.stripe.com/v1/checkout/sessions",
        data=urlencode(fields).encode("utf-8"),
        headers={
            "Authorization": "Basic " + base64.b64encode(
                (settings.secret_key + ":").encode("utf-8")
            ).decode("ascii"),
            "Content-Type": "application/x-www-form-urlencoded",
            "Idempotency-Key": attempt_key,
        },
        method="POST",
    )
    try:
        with opener(request, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError):
        raise StripeBillingError("Stripe sandbox checkout could not be created.") from None
    session_id = payload.get("id") if isinstance(payload, dict) else None
    checkout_url = payload.get("url") if isinstance(payload, dict) else None
    parsed = urlparse(checkout_url or "")
    if (
        not isinstance(session_id, str) or not session_id.startswith("cs_test_")
        or parsed.scheme != "https" or parsed.netloc != "checkout.stripe.com"
    ):
        raise StripeBillingError("Stripe returned an invalid sandbox checkout session.")
    return {"session_id": session_id, "checkout_url": checkout_url}


def verify_stripe_signature(
    *, raw_body: bytes, signature_header: str, secret: str,
    now: int | None = None, tolerance_seconds: int = 300,
) -> bool:
    """Verify Stripe-Signature t=.../v1=... with constant-time comparison."""
    if not isinstance(raw_body, bytes) or not raw_body or not secret.startswith("whsec_"):
        return False
    if not isinstance(signature_header, str) or len(signature_header) > 4096:
        return False
    timestamp_values: list[str] = []
    signatures: list[str] = []
    for part in signature_header.split(","):
        key, separator, value = part.strip().partition("=")
        if not separator:
            continue
        if key == "t":
            timestamp_values.append(value)
        elif key == "v1" and re.fullmatch(r"[a-fA-F0-9]{64}", value):
            signatures.append(value.lower())
    if len(timestamp_values) != 1 or not signatures:
        return False
    try:
        timestamp = int(timestamp_values[0])
    except ValueError:
        return False
    current = int(time.time()) if now is None else int(now)
    if abs(current - timestamp) > max(0, min(int(tolerance_seconds), 600)):
        return False
    signed_payload = timestamp_values[0].encode("ascii") + b"." + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


def normalize_verified_stripe_event(raw_body: bytes) -> dict[str, Any]:
    """Normalize only allowlisted Stripe event fields after signature verification.

    This function does not authorize tenant writes. The worker must resolve
    customer/subscription references against its own billing-account mapping.
    """
    try:
        event = json.loads(raw_body)
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise StripeBillingError("Stripe event payload is not valid JSON.") from exc
    if not isinstance(event, dict):
        raise StripeBillingError("Stripe event payload is invalid.")
    event_id = event.get("id")
    event_type = event.get("type")
    obj = event.get("data", {}).get("object") if isinstance(event.get("data"), dict) else None
    if (
        not isinstance(event_id, str) or not event_id.startswith("evt_")
        or event_type not in _EVENT_TYPES or not isinstance(obj, dict)
    ):
        raise StripeBillingError("Stripe event type or reference is not supported.")

    result: dict[str, Any] = {
        "event_id": event_id,
        "event_type": event_type,
        "payload_sha256": hashlib.sha256(raw_body).hexdigest(),
        "customer_ref": obj.get("customer") if isinstance(obj.get("customer"), str) else None,
        "subscription_ref": None,
        "invoice_ref": None,
        "tenant_ref": None,
        "subscription_status": None,
        "invoice_status": None,
        "amount_due_minor": None,
        "amount_paid_minor": None,
        "currency": None,
        "plan_code": None,
        "hosted_invoice_url": None,
        "invoice_pdf_url": None,
        "invoice_number": None,
    }
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    tenant_ref = obj.get("client_reference_id") or metadata.get("tenant_id")
    if tenant_ref is not None:
        if not isinstance(tenant_ref, str) or not _UUID_RE.fullmatch(tenant_ref):
            raise StripeBillingError("Stripe event contains an invalid tenant reference.")
        result["tenant_ref"] = str(uuid.UUID(tenant_ref))
    plan_code = metadata.get("plan_code")
    if plan_code is not None:
        if plan_code not in {"pilot", "team", "enterprise", "custom"}:
            raise StripeBillingError("Stripe event contains an unsupported plan code.")
        result["plan_code"] = plan_code

    if event_type == "checkout.session.completed":
        if obj.get("mode") != "subscription" or not isinstance(obj.get("subscription"), str):
            raise StripeBillingError("Checkout event is not a subscription session.")
        if obj.get("payment_status") not in {"paid", "no_payment_required"}:
            raise StripeBillingError("Checkout session is not confirmed as paid.")
        if not result["tenant_ref"]:
            raise StripeBillingError("Checkout event has no trusted tenant reference.")
        result["subscription_ref"] = obj["subscription"]
    elif event_type.startswith("customer.subscription."):
        status = obj.get("status")
        if status not in _ALLOWED_SUBSCRIPTION_STATUSES or not isinstance(obj.get("id"), str):
            raise StripeBillingError("Subscription event has an invalid status or reference.")
        result["subscription_ref"] = obj["id"]
        result["subscription_status"] = status
    else:
        if not isinstance(obj.get("id"), str):
            raise StripeBillingError("Invoice event has no provider invoice reference.")
        currency = obj.get("currency")
        due, paid = obj.get("amount_due"), obj.get("amount_paid")
        if (
            not isinstance(currency, str) or not re.fullmatch(r"[a-z]{3}", currency)
            or not isinstance(due, int) or isinstance(due, bool) or due < 0
            or not isinstance(paid, int) or isinstance(paid, bool) or paid < 0
        ):
            raise StripeBillingError("Invoice amount or currency is invalid.")
        result.update({
            "invoice_ref": obj["id"],
            "invoice_status": "paid" if event_type == "invoice.paid" else "open",
            "amount_due_minor": due,
            "amount_paid_minor": paid,
            "currency": currency.upper(),
            "hosted_invoice_url": obj.get("hosted_invoice_url") if isinstance(obj.get("hosted_invoice_url"), str) and obj.get("hosted_invoice_url", "").startswith("https://") else None,
            "invoice_pdf_url": obj.get("invoice_pdf") if isinstance(obj.get("invoice_pdf"), str) and obj.get("invoice_pdf", "").startswith("https://") else None,
            "invoice_number": obj.get("number") if isinstance(obj.get("number"), str) else None,
        })
        parent = obj.get("parent")
        if isinstance(parent, dict):
            details = parent.get("subscription_details")
            if isinstance(details, dict) and isinstance(details.get("subscription"), str):
                result["subscription_ref"] = details["subscription"]
    return result
