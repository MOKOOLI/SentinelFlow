# Signed webhook connector gateway

## What the gateway does

The optional FastAPI service exposes `POST /v1/webhooks/tickets` for provider-neutral inbound CRM/ticketing events. It verifies an HMAC-SHA256 signature, enforces a five-minute timestamp window, validates a bounded JSON contract, and claims an idempotency key in Neon before executing the existing five-stage workflow.

The caller receives the workflow result and editable draft. The governance response always requires human review and sets `can_send_automatically=false`. The gateway never sends messages to customers.

## Request contract

Required JSON fields:
- `ticket_id` (1–80 chars)
- `customer` (1–160 chars)
- `channel` (1–60 chars)
- `subject` (1–300 chars)
- `message` (1–5000 chars)
- optional `status`: Open, Approved, or Escalated

Required headers:
- `X-SentinelFlow-Event-Id`: 1–128 characters from A-Z, a-z, 0-9, dot, underscore, colon, or hyphen.
- `X-SentinelFlow-Timestamp`: Unix seconds.
- `X-SentinelFlow-Signature`: `sha256=<hex>`.

Signature input is `timestamp + "." + event_id + "." + raw_request_body`, signed with HMAC-SHA256 using `SENTINELFLOW_WEBHOOK_SECRET`. Requests older than five minutes are rejected. Event IDs are hashed before persistence; only their hash and payload digest are stored in the idempotency table.

## Example signing (Python)

```python
import hashlib, hmac, json, time, uuid, requests

secret = "COPY_FROM_RENDER_ENVIRONMENT"
event_id = str(uuid.uuid4())
timestamp = str(int(time.time()))
body = json.dumps({
    "ticket_id": "SYN-CRM-001",
    "customer": "Synthetic Customer",
    "channel": "CRM Sandbox",
    "subject": "Brake safety concern",
    "message": "Synthetic demo report: vehicle emits smoke near the brakes.",
    "status": "Open",
}, separators=(",", ":")).encode()
signed = timestamp.encode() + b"." + event_id.encode() + b"." + body
signature = "sha256=" + hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()

response = requests.post(
    "https://YOUR-RENDER-SERVICE.onrender.com/v1/webhooks/tickets",
    data=body,
    headers={
        "Content-Type": "application/json",
        "X-SentinelFlow-Event-Id": event_id,
        "X-SentinelFlow-Timestamp": timestamp,
        "X-SentinelFlow-Signature": signature,
    },
    timeout=30,
)
print(response.status_code, response.json())
```

## Current integration boundary

This is a live generic webhook gateway, not a prebuilt Salesforce, HubSpot, Zendesk, or ServiceNow connector. A provider-specific mapping and sandbox subscription still need to be configured by the customer. The gateway is single-workspace and shared-secret authenticated; it is not a replacement for OIDC/SSO, per-tenant identity, RBAC, network controls, or a full security review. Do not send real customer data to the portfolio endpoint.

## Operational safeguards and follow-up

- 1 MB request body limit and strict schema validation.
- HMAC signature covers timestamp, event ID, and raw body.
- Five-minute replay window and Neon-backed idempotency.
- Event IDs and ticket references are hashed in durable storage.
- Only the caller with the shared secret receives the draft.
- No outbound communication, CRM write-back, or automatic approval.
- Next: provider-specific OAuth, least-privilege scopes, tenant-aware secrets, rate limiting, retention/deletion, and end-to-end connector contract tests.
