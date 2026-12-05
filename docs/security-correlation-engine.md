# Security Correlation Engine

The Security Correlation Engine groups independent security signals into a single analyst-review incident when they share the same pseudonymous actor and overlap within a rolling 24-hour window.

## Correlation policy

The engine uses only existing tenant audit event types:
- **Access-denial burst:** at least 5 `resource_access_denied` events inside a rolling 15-minute window.
- **Invitation burst:** at least 8 `member_invited` events inside a rolling 60-minute window.
- **Privilege/membership change:** one or more `member_role_changed`, `member_suspended`, `member_reactivated`, or `owner_transferred` events.

At least two distinct signal families are required for an incident. An access-denial burst combined with a privilege/membership change is High. A correlated combination without that pattern is Medium. Ownership transfer contributes to the privilege/membership family and is High only when paired with another distinct family.

## Data coverage and privacy

- Uses the existing verified OIDC identity and tenant RLS context.
- Reads at most 5,000 audit events from the preceding 168 hours.
- Correlates only the most recent 24-hour period.
- If the query returns 5,000 rows, all correlations are suppressed because the historical sample may be truncated.
- Uses actor references already pseudonymized by the tenant event loader.
- Actorless events and events from other actors are never combined.
- Does not display raw IDs, arbitrary JSON, customer content, ticket messages or credentials.

## Workflow

The page is read-only until a user with Owner, Admin or Auditor role explicitly chooses to create review cases. Case keys are idempotent per actor per UTC day. Existing case statuses and assignments are not overwritten. Analysts may inspect findings but cannot create cases.

## Limitations

This is deterministic actor-and-time correlation, not causal analysis, attack attribution, machine learning, SIEM, or proof of compromise. A shared actor and time window do not establish that events belong to a malicious sequence. The engine does not read IdP login, IP reputation, device, endpoint, network-flow or live telemetry. No automated account suspension, role change, request blocking, external messaging, migration, secret, environment change or production deployment is introduced.
