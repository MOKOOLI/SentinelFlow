# Incident Investigation Chat

## Scope
Adds deterministic analyst Q&A over the currently selected `InvestigationBrief`. It does not call an LLM, execute user instructions, query additional systems, or mutate the incident.

## Supported question families
- Recorded evidence and key signals (with stable E01…E100 references scoped to the current brief).
- Information gaps and unavailable telemetry.
- Alternative explanations, explicitly labeled as hypotheses.
- Human-led next steps.
- A concise management summary.

Unsupported questions receive a bounded explanation of supported topics rather than a speculative answer. Empty questions and questions over 500 characters are rejected.

## Safety
- Answers are generated from the current case brief only.
- Evidence references point to the brief's ordered, allowlisted evidence items.
- The assistant does not infer attacker identity, intent, causation, or compromise probability.
- No external LLM provider receives tenant data.
- No case update, assignment, account suspension, role change, session revocation, network block, or notification is performed.
- Chat history is held in Streamlit session state and is not persisted to the database.

## Limitations
This is deterministic intent routing and templated response composition, not a generative AI model. The same source coverage, allowlist, tenant RLS, and telemetry limitations as the investigation brief apply.
