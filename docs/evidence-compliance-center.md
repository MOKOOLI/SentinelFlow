# Evidence & Compliance Center

The Evidence & Compliance Center builds an on-demand, privacy-minimized JSON snapshot from existing tenant-scoped security audit events and persistent risk-case metadata.

## Package contents

- Schema version and UTC generation timestamp.
- Pseudonymous tenant reference and selected reporting period.
- Up to 200 security audit events for the selected period.
- Up to 200 persistent risk cases.
- Allowlisted event details: slug, from_role, to_role and role.
- Risk rule, severity, score, status and timestamps.
- SHA-256 digest over canonical JSON payload (excluding the digest field itself).

## Privacy exclusions

The package intentionally excludes:
- customer messages, ticket content and free-text case titles/explanations;
- raw user, tenant, membership, case and target identifiers;
- invitation tokens, credentials and secrets;
- free-text investigation notes;
- identity-provider login/session logs and network/device telemetry.

References are pseudonymized using namespace-separated SHA-256 hashes. The output is a bounded operational snapshot, not an exhaustive audit archive.

## Integrity semantics

The digest detects changes to the exported payload when checked with verify_evidence_pack. It is not a digital signature, trusted timestamp, blockchain inclusion proof, independent attestation or compliance certification. The generator does not submit transactions or contact external systems.

## Access and rollout

- The page requires an authenticated OIDC identity and selected active tenant.
- Each database read uses the existing verified tenant context and RLS.
- The package is generated on demand; no new tables, migrations, background jobs, secrets, environment variables or external integrations are introduced.
- Persistent risk-case content depends on the separately reviewed schema from PR #39.
- Counts are bounded to the returned page sizes and must not be interpreted as a full compliance inventory.
