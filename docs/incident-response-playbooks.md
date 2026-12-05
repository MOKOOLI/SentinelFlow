# Incident Response Playbooks

SentinelFlow can render deterministic, severity-scaled response checklists for persistent risk cases.

## Priority mapping

- High severity: P1 playbook with evidence validation, incident lead assignment, evidence preservation, scope assessment, containment review, internal coordination and documented closeout.
- Medium severity: P2 playbook with signal validation, related-activity review, reviewer assignment and disposition.
- Low severity: P3 playbook with the same reduced triage sequence.
- Resolved and false-positive cases do not receive an active response plan.
- Unknown severity values receive a conservative manual-review plan.

## Safety and execution boundary

The planner is guidance-only. It does not:
- disable or suspend users, revoke sessions, or change roles;
- call identity providers, SIEMs, ticketing systems, email, Slack or webhooks;
- send customer communications;
- run shell commands or modify infrastructure;
- automatically resolve cases or mark steps complete.

Containment is a review recommendation only. Any identity or access action must be separately performed by an authorized operator through the organization's approved identity provider and change-control process.

Plans are generated from existing tenant-scoped cases. This feature introduces no new database tables, background jobs, external integrations, secrets or production configuration changes. The underlying risk-case migration remains separately gated by PR #39.
