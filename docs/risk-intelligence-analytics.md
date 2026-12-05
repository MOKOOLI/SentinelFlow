# Risk Intelligence & Trend Analytics

This module provides descriptive and directional analysis over existing tenant-scoped security audit events and current risk-case records.

## Metrics

- Daily total audit-event counts for the selected 14/30/90/180/365-day window.
- Daily sensitive-event counts: access denials, invitations, role changes, member suspension/reactivation and ownership transfers.
- Earlier-window baseline versus recent-window daily average.
- Direction label (increasing, decreasing, relatively stable) using transparent thresholds.
- Current active-case severity distribution from the latest returned case records.

## Directional estimate

When there are at least 10 audit events across at least 4 distinct sensitive-activity days, and the event query has not reached its 200-row cap, the module may produce a seven-day sensitive-event volume estimate using ordinary least-squares linear regression over daily counts.

The estimate is deliberately limited:
- It forecasts event volume, not compromise probability or attacker intent.
- It is labelled very low or low confidence, not a calibrated probability.
- It is suppressed for sparse data or capped event samples.
- It cannot anticipate changes in staffing, policy, attacker behavior or logging coverage.

## Data coverage

- Reads are performed after revalidating OIDC identity and active tenant context.
- Audit-event queries are limited to the latest 200 records in the selected window.
- Case exposure is based on the up to 200 severity-prioritized current-state risk cases; case counts are not historical and are not filtered to the audit-event period.
- A full 200-row sample is treated as potentially truncated and is disclosed in the UI.
- No raw user IDs, customer content, ticket messages, free-text notes or credentials are displayed.

## Boundaries

This is explainable descriptive analytics, not an ML classifier, SIEM, live telemetry system, breach prediction service or compliance certification. It does not create cases, change assignments, suspend accounts, block requests or perform automated response. No new tables, migrations, secrets, environment variables, external integrations or production changes are introduced.
