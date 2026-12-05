# Integration readiness center

The Streamlit workspace includes an **Integration readiness** page for deployment operators.

It reports only whether required environment variables are present. It never renders their values, database URLs, or signing secrets. The Neon status uses the existing safe database health check (`SELECT 1`) and displays only a generic error type if unavailable.

## Readiness signals

- `DATABASE_URL`: Neon connection string presence and live connection check.
- `SENTINELFLOW_WEBHOOK_SECRET`: signing secret presence; cryptographic validity is verified only by a signed request.
- `SENTINELFLOW_WORKSPACE_ID`: namespace label only, not authentication or tenant isolation.
- `SENTINELFLOW_WEBHOOK_URL`: optional endpoint used by the smoke client.
- `OPENAI_API_KEY`: optional response-drafting integration; not required for deterministic workflows.

The signed webhook smoke test is marked ready only when the database is reachable and the database URL, signing secret, and endpoint URL are present.

## Important boundaries

A green configuration check is not a security certification and does not prove that a third-party provider is connected. The generic webhook gateway still needs provider-specific adapters and a real signed event test. No customer-facing outbound messages are sent. Use synthetic data until authentication, tenant isolation, rate limiting, retention controls, and a production security review are complete.
