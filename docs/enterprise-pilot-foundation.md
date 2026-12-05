# Enterprise pilot foundation

## What is implemented in this increment

- A dedicated Neon PostgreSQL project in the Frankfurt region for SentinelFlow's portfolio audit metadata.
- Optional durable workflow-run metadata persistence, scoped by a server-side `SENTINELFLOW_WORKSPACE_ID`.
- Idempotent inserts keyed by workspace and run ID.
- A privacy-minimizing record: hashed ticket reference; no raw customer name, subject, message, response draft, or stage summary.
- A read-only view of recent persisted run metadata in the app.
- A safe fallback: if the database is unavailable, workflow execution continues and the app reports persistence as unavailable.

## Security boundary — important

The workspace key is deployment configuration, not user authentication. It provides logical partitioning for this single showcase deployment, not verified multi-tenant isolation. Do not load real customer data into this portfolio deployment.

Before a customer pilot, implement and independently review:
1. OIDC/SSO authentication and server-side role authorization.
2. Tenant identity derived from verified identity claims, never from a browser form or request parameter.
3. Database row-level security or separate tenant schemas/databases, least-privilege database roles, and migration ownership separation.
4. Retention schedules, deletion workflows, backup/restore tests, audit access controls, and incident response.
5. Encryption/key management, secrets rotation, dependency and infrastructure scanning, and a privacy impact assessment.

## Integration strategy

The product remains provider-neutral. The next integration step is a sandbox connector for a selected CRM/ticketing provider, with:
- signed webhook verification;
- idempotency keys and replay protection;
- least-privilege read scopes first;
- explicit human approval for write actions;
- a connector contract test suite and synthetic fixtures.

No external CRM, email, WhatsApp, or customer-facing send action is enabled in this release.

## Pilot measurement plan

Establish a baseline before enabling assistance. Compare a controlled cohort on median handling time, first-response time, resolution quality, reopen rate, escalation precision/recall, critical-case miss rate, unsupported-policy rate, human edit/override rate, and cost per resolved ticket. Safety and resolution quality are guardrails, not optimization targets to trade away.
