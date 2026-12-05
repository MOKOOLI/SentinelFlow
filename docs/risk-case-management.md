# Risk Case Management

This feature adds persistent tenant-scoped investigation cases on top of the Threat & Risk Engine.

## Migration
Apply `20261205_004_risk_case_management.sql` only after testing it on a temporary Neon branch. It creates `sf_risk_cases` and `sf_risk_case_history`, enables and forces RLS, and installs tenant/role policies. It does not modify existing customer or ticket tables.

## Roles
- Owner, Admin, Auditor: create and update cases, assign active organization members, add review notes.
- Analyst: read cases and history only.
- Assignment accepts only an active member of the current organization.
- Every list, lookup, insert, and update is tenant-scoped.

## Case lifecycle
Statuses: open, investigating, resolved, false_positive. Detection synchronization is idempotent on (tenant_id, finding_key) and never resets an existing case's status or assignment. Status changes, assignment changes, case creation and notes are recorded in the append-only history table.

## Privacy and limitations
Actor references are opaque hashes. Case notes must not contain credentials, invitation tokens, or customer content. This is a reviewer-operated case queue, not automated incident response. No email, Slack, SIEM, IdP or network telemetry integration is included.
