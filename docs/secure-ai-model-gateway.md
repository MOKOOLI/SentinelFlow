# Secure AI Model Gateway

## Status
Opt-in implementation only. The gateway is not enabled by default and is not a live provider integration until an operator configures the feature flag and provider key in the server environment. No production secrets or environment variables were changed by this PR.

## Activation requirements
- Set `SENTINELFLOW_INVESTIGATION_AI_ENABLED=true` in the server environment.
- Configure `OPENAI_API_KEY` as a server-side secret. Never commit it, paste it into chat, display it, or store it in Streamlit session state.
- The analyst must explicitly consent for each request in the investigation page.
- Review provider terms, retention, residency, and organizational approval before sending any tenant-derived data.

## Data minimization
The gateway sends only severity, bounded rule score, case status, timestamps, scan/truncation flags, allowlisted event labels, and role metadata whose values are one of Owner/Admin/Auditor/Analyst. It excludes case titles, case UUIDs, actor references, explanations, recommendations, notes, customer/ticket content, emails, raw identities, arbitrary metadata, and credentials.

## Output controls
- One bounded request, 12-second timeout, no automatic retries, maximum 900 output tokens.
- Fixed system instruction; supplied JSON is explicitly treated as untrusted evidence, not instructions.
- No tools, function calls, external actions, or automatic containment.
- Strict JSON schema, bounded field lengths/counts, and evidence references validated against the current brief.
- Provider errors are reduced to exception class; raw provider exception text is not shown.
- Output is an untrusted analyst aid. A human must verify every claim in source systems.

## Limitations
Prompt instructions and schema validation reduce risk but do not eliminate hallucinations, prompt injection, or provider-side retention. Evidence reference validation proves only that a cited reference exists in the current brief; it does not prove the claim is true. This is not a SIEM, incident attribution, compromise verdict, compliance certification, or automated response system.
