# Unified Security Incident Graph

The graph page provides a bounded, privacy-minimized relationship view across pseudonymous actor references, allowlisted tenant audit-event families, and correlated incidents.

## Scope

- Graph window: latest rolling 24 hours.
- Source scan: tenant-scoped audit events from the preceding 168 hours, bounded at 5,000 rows.
- Maximum visible actors: 60, ranked by included event count and latest activity.
- Allowlisted event types: access denied, invitation created, role changed, member suspended, member reactivated, ownership transferred.
- Actorless events and unknown event types are omitted.
- If the 5,000-row source limit is reached, the graph is withheld rather than showing potentially incomplete relationships.

## Graph model

- Actor nodes use the existing pseudonymous actor references.
- Signal nodes aggregate allowlisted event families.
- Incident nodes represent correlated incidents from the deterministic correlation engine.
- Edges represent recorded actor-to-event-family counts and actor/evidence relationships for correlated incidents.
- Node selection highlights immediate graph neighbors and displays the safe detail summary.

## Privacy and safety

No raw user IDs, email addresses, customer ticket content, arbitrary event JSON, credentials, or direct identifiers are displayed. The graph is derived from the existing tenant RLS-scoped audit loader. It does not introduce a new data source or persistence schema.

The graph depicts observed relationships only. Shared actor/time context does not establish causality, attacker intent, or compromise. The page performs no automated containment, access change, request blocking, external messaging, or integrations. Persistent case creation remains an explicit action available only to Owner, Admin and Auditor roles.

## Limits

This is not a full SIEM or live identity/device/network telemetry graph. It visualizes only the event families already recorded in the SentinelFlow tenant audit ledger.
