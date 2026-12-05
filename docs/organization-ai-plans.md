# Organization AI Plans & Quota Management

## Organization plans
Each organization can have one active plan: Pilot, Team, Enterprise, or Custom. Presets are editable quota templates, not commercial offers or prices:
- Pilot: 20 requests/hour, 100,000 token units/30 days, 1 concurrent request.
- Team: 200 requests/hour, 1,000,000 token units/30 days, 3 concurrent requests.
- Enterprise: 1,000 requests/hour, 10,000,000 token units/30 days, 10 concurrent requests.

Owners can edit quotas within strict safety ceilings. These are initial engineering defaults and must be adjusted before any customer contract or paid plan.

## Model access
The server operator defines `SENTINELFLOW_AI_MODEL_CATALOG` as a comma-separated allowlist. An organization Owner can grant access only to models in that catalog. External AI must also be enabled in the organization plan, the existing global feature flag must be enabled, a server-side provider key must exist, and the analyst must consent for each request.

## Authorization and audit
- Only verified organization Owner can change plans and quotas.
- Admin, Auditor, and Analyst can read the current plan; they cannot change it.
- RLS is enabled and forced on plan and plan-event tables.
- Every plan update writes an append-only policy snapshot event.
- No prices, payment data, or billing integrations are represented.

## Deployment
Migration `20261205_006_tenant_ai_plans.sql` is staged only. Apply after review and grant least-privilege runtime permissions. No Neon or Production migration is performed by this PR.
