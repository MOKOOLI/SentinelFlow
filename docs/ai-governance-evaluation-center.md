# AI Governance & Model Evaluation Center

## Scope
This increment adds privacy-minimized telemetry and a tenant-gated, session-scoped review dashboard for the opt-in investigation model gateway.

## Recorded fields
Only a random run reference, UTC timestamp, model label, latency, provider-reported input/output token counts (when available), evidence count, finding count, citation counts, and a human review label are recorded. No generated summary, claim text, case ID/title, actor reference, raw evidence, customer content, prompt, or provider error is stored in the governance record.

## Metrics
- Average response latency.
- Total tokens, only across runs where both provider usage values are available.
- Finding citation rate: findings with at least one validated evidence reference divided by all findings.
- Evidence coverage: unique cited evidence references divided by available evidence references.
- Human review completion and verified / needs-revision / rejected counts.

These are operational signals, not factual accuracy, hallucination rate, or proof that a cited claim is correct. Human verification remains mandatory. Token counts are not a monetary cost estimate; no provider pricing is assumed.

## Access and retention
The dashboard requires an authenticated OIDC identity and active tenant context. Access is limited to Owner, Admin, and Auditor roles. Records live only in the current Streamlit session, are capped at 200 runs, and are not written to Neon or exported. They disappear when the session is lost.

## Demo and production status
No synthetic records are substituted for missing live telemetry. An empty dashboard means no AI runs have been recorded in the current session. The model gateway remains disabled unless explicitly enabled server-side and a provider key is configured; per-request analyst consent is still required. This PR does not configure secrets, enable external AI, change the database, or deploy production.
