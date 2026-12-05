# Behavioral Anomaly Detection

This feature adds a conservative, explainable per-actor activity-surge heuristic over the existing tenant security-event ledger.

## Detection method

- Reads up to 5,000 recorded events from the preceding 168 hours using the existing tenant-scoped, RLS-context-aware loader.
- Compares each pseudonymous actor's latest rolling 24-hour event count with six preceding 24-hour windows.
- Requires at least 6 baseline events across at least 3 of the 6 prior windows.
- Requires at least 8 events in the current window and a rate at least 3 times the actor's own baseline average.
- Labels qualifying surges Medium; labels a surge High only at 15 or more current events and at least 5 times baseline.
- Ignores actorless events for per-actor detection while retaining them in the scanned-row count for sample-coverage checks.
- Suppresses all findings if the query returns its full 5,000-row limit, because the historical baseline may be truncated.

## Workflow

The page displays pseudonymous actor references, current counts, baseline averages, multipliers, explanations and a recommended human review action. Owners, Admins and Auditors may explicitly create persistent risk cases. Case insertion is idempotent per actor per UTC day; existing case status and assignments are not overwritten. Analysts may view results but cannot create cases.

## Privacy and safety

- Uses the existing tenant-scoped query and verified OIDC membership context.
- Displays no raw user IDs, customer content, ticket messages, unrestricted event JSON or credentials.
- No account suspension, role changes, request blocking, messages or automatic containment.
- No new tables, migrations, secrets, environment variables, external integrations or production deployment.

## Limitations

This is a deterministic activity-volume heuristic, not machine learning, a calibrated UEBA system, SIEM, proof of compromise, or a malicious-intent classifier. It uses only events already recorded in `sf_tenant_security_events`; it does not have IdP sign-in, IP reputation, device, endpoint, network-flow or live telemetry. A legitimate operational change can produce a surge, so every finding requires human validation.
