"""Stripe HTTP ingress tests: signature, bounded payload and isolated DB role."""
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

import connector_api
from sentinelflow.stripe_webhook_worker import StripeWebhookProcessingError

SECRET = "whsec_test_secret"
WORKER_DSN = "postgresql://billing-worker.invalid/sentinelflow"
TENANT = "6a1a0b7a-6b7c-4c54-a4b5-c2b43f4a91d2"


def stripe_event_body() -> bytes:
    return json.dumps({
        "id": "evt_http_ingress_001",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": "cs_test_001",
            "mode": "subscription",
            "payment_status": "paid",
            "customer": "cus_http_001",
            "subscription": "sub_http_001",
            "client_reference_id": TENANT,
            "metadata": {"plan_code": "team"},
        }},
    }, separators=(",", ":")).encode()


def signature_for(body: bytes, timestamp: int | None = None) -> str:
    sent_at = str(int(time.time()) if timestamp is None else timestamp)
    signed = sent_at.encode() + b"." + body
    digest = hmac.new(SECRET.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={sent_at},v1={digest}"


class FakeConnection:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def configure(monkeypatch, outcome="processed"):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("BILLING_WORKER_DATABASE_URL", WORKER_DSN)
    monkeypatch.setenv("DATABASE_URL", "postgresql://tenant-runtime.invalid/app")
    connections = []
    calls = []

    def connect(dsn, **kwargs):
        connections.append((dsn, kwargs))
        return FakeConnection()

    def process(conn, event):
        calls.append(event)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(connector_api.psycopg, "connect", connect)
    monkeypatch.setattr(connector_api, "process_verified_stripe_event", process)
    return connections, calls


def test_stripe_ingress_verifies_signature_and_uses_only_worker_dsn(monkeypatch):
    connections, calls = configure(monkeypatch)
    body = stripe_event_body()
    client = TestClient(connector_api.app)

    response = client.post(
        "/v1/webhooks/stripe",
        content=body,
        headers={
            "Content-Type": "application/json",
            "Stripe-Signature": signature_for(body),
        },
    )

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "processed": True, "duplicate": False}
    assert connections == [(WORKER_DSN, {"connect_timeout": 5})]
    assert calls[0]["event_id"] == "evt_http_ingress_001"
    assert calls[0]["tenant_ref"] == TENANT
    assert calls[0]["payload_sha256"] == hashlib.sha256(body).hexdigest()


def test_stripe_ingress_rejects_bad_signature_before_database_access(monkeypatch):
    connections, calls = configure(monkeypatch)
    client = TestClient(connector_api.app)
    response = client.post(
        "/v1/webhooks/stripe",
        content=stripe_event_body(),
        headers={"Content-Type": "application/json", "Stripe-Signature": "t=1,v1=bad"},
    )
    assert response.status_code == 401
    assert connections == []
    assert calls == []


def test_stripe_ingress_enforces_body_limit(monkeypatch):
    connections, calls = configure(monkeypatch)
    body = b" " * (connector_api.MAX_BODY_BYTES + 1)
    client = TestClient(connector_api.app)
    response = client.post(
        "/v1/webhooks/stripe",
        content=body,
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Stripe-Signature": signature_for(body),
        },
    )
    assert response.status_code == 413
    assert connections == []
    assert calls == []


def test_stripe_ingress_returns_idempotent_duplicate(monkeypatch):
    connections, calls = configure(monkeypatch, outcome="duplicate")
    body = stripe_event_body()
    client = TestClient(connector_api.app)
    response = client.post(
        "/v1/webhooks/stripe",
        content=body,
        headers={"Content-Type": "application/json", "Stripe-Signature": signature_for(body)},
    )
    assert response.status_code == 202
    assert response.json()["duplicate"] is True
    assert response.headers["X-SentinelFlow-Idempotent-Replay"] == "true"
    assert len(connections) == 1
    assert len(calls) == 1


def test_stripe_ingress_hides_worker_database_errors_and_requests_retry(monkeypatch):
    configure(monkeypatch, outcome=StripeWebhookProcessingError(
        "Stripe event processing failed; transaction was rolled back.", retryable=True
    ))
    client = TestClient(connector_api.app)
    body = stripe_event_body()
    response = client.post(
        "/v1/webhooks/stripe",
        content=body,
        headers={"Content-Type": "application/json", "Stripe-Signature": signature_for(body)},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "Stripe billing event could not be persisted; retry later."


def test_stripe_ingress_rejects_missing_worker_dsn(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("BILLING_WORKER_DATABASE_URL", raising=False)
    body = stripe_event_body()
    response = TestClient(connector_api.app).post(
        "/v1/webhooks/stripe",
        content=body,
        headers={"Content-Type": "application/json", "Stripe-Signature": signature_for(body)},
    )
    assert response.status_code == 503


def test_stripe_ingress_does_not_retry_permanent_billing_conflicts(monkeypatch):
    configure(monkeypatch, outcome=StripeWebhookProcessingError(
        "A billing reference conflicts with an existing provider-owned record."
    ))
    client = TestClient(connector_api.app)
    body = stripe_event_body()
    response = client.post(
        "/v1/webhooks/stripe",
        content=body,
        headers={"Content-Type": "application/json", "Stripe-Signature": signature_for(body)},
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "Stripe event was rejected by billing safeguards."
