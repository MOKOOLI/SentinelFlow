# Webhook receipt failure semantics

The connector gateway uses a persistent receipt per workspace and hashed event reference.

- A new event is claimed as `processing` before the workflow runs.
- A completed event is treated as an idempotent duplicate and is not run again.
- A failed event may be retried with the same event ID and identical payload.
- An event already marked `processing` returns HTTP 409 with `Retry-After: 5`; the gateway does not start a second workflow while the first receipt remains active.
- Receipt-state database failures return a generic HTTP 503. Provider exception text, SQL details, and connection strings are not returned to callers.

## Operational limitation

A process crash after claiming an event can leave its receipt in `processing`. This release deliberately does not reclaim stale processing records automatically: without a lease/heartbeat and a proven idempotent workflow side-effect boundary, automatic reclaim could run the same event twice. An operator must inspect the receipt before any manual recovery.

This is a provider-neutral pilot gateway, not a production multi-tenant integration. Configure a real database and signing secret before running the smoke client. Use synthetic data only.
