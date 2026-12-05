import hashlib
import hmac
import json
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sentinelflow.stripe_billing import (
    StripeBillingError,
    StripeSandboxSettings,
    create_sandbox_checkout_session,
    normalize_verified_stripe_event,
    verify_stripe_signature,
)

SECRET = "whsec_test_secret"
TENANT = "6a1a0b7a-6b7c-4c54-a4b5-c2b43f4a91d2"


def settings():
    return StripeSandboxSettings(
        secret_key="sk_test_example",
        webhook_secret=SECRET,
        public_app_url="https://sentinelflow.example",
        price_ids={
            "pilot_monthly": "price_test_pilot",
            "team_monthly": "price_test_team",
            "enterprise_monthly": "price_test_enterprise",
        },
    )


def sign(body, timestamp):
    digest = hmac.new(
        SECRET.encode(), str(timestamp).encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def event(event_type, obj, event_id="evt_test_123"):
    return json.dumps({
        "id": event_id, "type": event_type, "data": {"object": obj},
    }, separators=(",", ":")).encode()


def test_settings_require_test_key_and_webhook_secret():
    env = {
        "STRIPE_SECRET_KEY": "sk_live_no", "STRIPE_WEBHOOK_SECRET": SECRET,
        "SENTINELFLOW_PUBLIC_APP_URL": "https://app.example",
        "SENTINELFLOW_STRIPE_PRICE_PILOT_MONTHLY": "price_a",
        "SENTINELFLOW_STRIPE_PRICE_TEAM_MONTHLY": "price_b",
        "SENTINELFLOW_STRIPE_PRICE_ENTERPRISE_MONTHLY": "price_c",
    }
    with pytest.raises(StripeBillingError, match="test-mode"):
        StripeSandboxSettings.from_env(env)


def test_settings_require_https_and_all_server_prices():
    env = {
        "STRIPE_SECRET_KEY": "sk_test_x", "STRIPE_WEBHOOK_SECRET": SECRET,
        "SENTINELFLOW_PUBLIC_APP_URL": "http://app.example",
        "SENTINELFLOW_STRIPE_PRICE_PILOT_MONTHLY": "price_a",
        "SENTINELFLOW_STRIPE_PRICE_TEAM_MONTHLY": "price_b",
        "SENTINELFLOW_STRIPE_PRICE_ENTERPRISE_MONTHLY": "price_c",
    }
    with pytest.raises(StripeBillingError, match="HTTPS"):
        StripeSandboxSettings.from_env(env)


def test_checkout_uses_server_price_and_tenant_metadata():
    captured = {}

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self):
            return json.dumps({
                "id": "cs_test_abc",
                "url": "https://checkout.stripe.com/c/pay/cs_test_abc",
            }).encode()

    def fake_open(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return Response()

    result = create_sandbox_checkout_session(
        settings(), tenant_id=TENANT, plan_code="team_monthly",
        billing_email="owner@example.com", opener=fake_open,
    )
    fields = parse_qs(captured["request"].data.decode())
    assert result["session_id"] == "cs_test_abc"
    assert fields["line_items[0][price]"] == ["price_test_team"]
    assert fields["client_reference_id"] == [TENANT]
    assert fields["subscription_data[metadata][tenant_id]"] == [TENANT]
    assert fields["success_url"][0].startswith("https://sentinelflow.example/")
    assert captured["request"].get_header("Idempotency-key")


def test_checkout_rejects_unknown_plan_and_invalid_tenant():
    with pytest.raises(StripeBillingError, match="plan"):
        create_sandbox_checkout_session(
            settings(), tenant_id=TENANT, plan_code="custom-price-from-browser"
        )
    with pytest.raises(StripeBillingError, match="tenant"):
        create_sandbox_checkout_session(
            settings(), tenant_id="tenant-from-query-param", plan_code="pilot_monthly"
        )


def test_checkout_rejects_non_stripe_checkout_url():
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self):
            return b'{"id":"cs_test_bad","url":"https://evil.example/steal"}'

    with pytest.raises(StripeBillingError, match="invalid sandbox"):
        create_sandbox_checkout_session(
            settings(), tenant_id=TENANT, plan_code="pilot_monthly",
            opener=lambda *a, **k: Response(),
        )


def test_signature_verifies_and_rejects_tampering():
    body = b'{"id":"evt_1"}'
    timestamp = int(time.time())
    header = sign(body, timestamp)
    assert verify_stripe_signature(
        raw_body=body, signature_header=header, secret=SECRET, now=timestamp
    )
    assert not verify_stripe_signature(
        raw_body=body + b" ", signature_header=header, secret=SECRET, now=timestamp
    )


def test_signature_rejects_stale_timestamp_and_malformed_header():
    body = b'{"id":"evt_1"}'
    assert not verify_stripe_signature(
        raw_body=body, signature_header=sign(body, 100), secret=SECRET, now=1000
    )
    assert not verify_stripe_signature(
        raw_body=body, signature_header="t=bad,v1=nope", secret=SECRET, now=1000
    )


def test_checkout_completed_event_requires_paid_subscription_and_tenant():
    body = event("checkout.session.completed", {
        "mode": "subscription", "payment_status": "paid",
        "client_reference_id": TENANT, "subscription": "sub_test_1",
        "customer": "cus_test_1",
    })
    result = normalize_verified_stripe_event(body)
    assert result["tenant_ref"] == TENANT
    assert result["subscription_ref"] == "sub_test_1"
    assert result["customer_ref"] == "cus_test_1"


def test_checkout_event_rejects_unpaid_or_missing_tenant():
    unpaid = event("checkout.session.completed", {
        "mode": "subscription", "payment_status": "unpaid",
        "client_reference_id": TENANT, "subscription": "sub_test_1",
    })
    with pytest.raises(StripeBillingError, match="not confirmed"):
        normalize_verified_stripe_event(unpaid)
    missing_tenant = event("checkout.session.completed", {
        "mode": "subscription", "payment_status": "paid",
        "subscription": "sub_test_1",
    })
    with pytest.raises(StripeBillingError, match="tenant"):
        normalize_verified_stripe_event(missing_tenant)


def test_subscription_event_accepts_only_allowlisted_status():
    body = event("customer.subscription.updated", {
        "id": "sub_test_2", "status": "active", "customer": "cus_test_2",
        "metadata": {"tenant_id": TENANT},
    })
    assert normalize_verified_stripe_event(body)["subscription_status"] == "active"
    invalid = event("customer.subscription.updated", {
        "id": "sub_test_2", "status": "made_up",
    })
    with pytest.raises(StripeBillingError, match="status"):
        normalize_verified_stripe_event(invalid)


def test_invoice_event_validates_minor_units_and_currency():
    body = event("invoice.paid", {
        "id": "in_test_1", "customer": "cus_test_3",
        "amount_due": 1200, "amount_paid": 1200, "currency": "usd",
    })
    result = normalize_verified_stripe_event(body)
    assert result["amount_paid_minor"] == 1200
    assert result["currency"] == "USD"
    assert result["invoice_status"] == "paid"
    bad = event("invoice.paid", {
        "id": "in_test_2", "amount_due": -1, "amount_paid": 0, "currency": "usd",
    })
    with pytest.raises(StripeBillingError, match="amount"):
        normalize_verified_stripe_event(bad)


def test_unsupported_event_type_is_rejected():
    with pytest.raises(StripeBillingError, match="not supported"):
        normalize_verified_stripe_event(event("charge.refunded", {"id": "ch_1"}))
