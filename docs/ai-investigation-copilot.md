# AI Security Investigation Copilot

## Purpose
The Copilot provides a structured, human-readable investigation brief for an existing tenant risk case. The first release is deliberately deterministic and local. It is an evidence-grounded investigation assistant, not an autonomous agent or an AI verdict.

## Data flow
- Requires configured OIDC, a validated signed-in identity, an explicitly selected active tenant, and the existing tenant RLS context.
- Reads at most 200 persistent risk cases and 5,000 audit events from the existing tenant security ledger.
- Builds a 24-hour evidence window ending at the case detection time (or current time if earlier).
- Includes only events matching the case's pseudonymous actor reference and six allowlisted event types.
- Includes only allowlisted role metadata (from_role, to_role, role).
- Limits each brief to 100 evidence items and discloses truncation or a 5,000-row source cap.
- Exports Markdown containing a short case reference, pseudonymous actor reference, timestamps, allowlisted evidence and analyst guidance.

## Interpretation policy
The report separates recorded facts, hypotheses to validate, analyst questions, recommended human-led steps, and limitations. Hypotheses are explicitly not conclusions. Same-actor/time proximity is not proof of causation, compromise, or intent. Missing events do not prove absence.

## Privacy and safety
- No external LLM provider is called; tenant audit data remains in the configured database and application process.
- No raw identity values, emails, customer content, arbitrary JSON, credentials, or case free-text notes are exported.
- No case status, assignment, or review history is mutated.
- No account suspension, role change, session revocation, network blocking, messaging, or other containment action is executed.
- The workspace fails closed when identity, tenant context, or database access is unavailable.

## Limitations
The source is the existing tenant security audit ledger only. Identity-provider login/session, IP reputation, device, endpoint, network-flow, and external SaaS telemetry are not connected. The deterministic report is not an LLM response, SIEM, attack attribution, compliance certification, or proof of compromise.

## Future LLM integration gate
A future optional model adapter must be separately reviewed. It must use explicit tenant-admin opt-in, approved data minimization, a provider-retention assessment, prompt-injection-resistant structured evidence, source-linked claims, output validation, and human review. No raw customer content or secrets may be sent.
