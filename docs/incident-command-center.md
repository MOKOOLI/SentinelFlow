# Incident Command Center

The Incident Command Center is a read-only, tenant-scoped operational view over persistent risk cases.

## Capabilities

- Summarizes active, high, medium, unassigned and investigating cases.
- Filters the response queue by severity and active status.
- Ranks cases by severity, risk score and update time.
- Shows case metadata, pseudonymous actor reference and the recommended response plan.
- Displays up to 50 recent history records for the selected case.
- Uses the existing verified OIDC identity and tenant RLS context for each database read.

## Boundaries

- The service returns at most 200 cases for the active tenant; displayed totals are explicitly scoped to that returned page.
- The workspace is read-only. It does not update case status or assignment.
- It does not call identity providers, SIEMs, ticketing tools, email, chat, webhooks or external APIs.
- It does not execute containment or access changes.
- No new tables, migrations, secrets, environment variables or production changes are required.
- The existing risk-case schema from PR #39 must be applied before this page can display persistent records.

## Queue ranking

Active cases are sorted by severity (high, medium, low, then unknown), descending risk score, then most recently updated. Resolved and false-positive cases are excluded from the active queue.
