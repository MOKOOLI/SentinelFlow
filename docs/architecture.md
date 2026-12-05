# Architecture and decision boundaries

## MVP flow

```text
Customer message
      |
      v
Ticket normalization
      |
      v
Deterministic triage engine
  | intent | priority | sentiment | reasons
      |
      v
Response draft generator
      |
      v
Human review workspace
  | approve locally | edit | escalate
      |
      v
Session audit log + CSV export
```

## Why deterministic triage first?

The initial engine is intentionally inspectable and repeatable. It provides a baseline that can be tested, reviewed, and compared before introducing a probabilistic model. The confidence field is a heuristic signal, not a calibrated model probability.

## Human-in-the-loop boundary

The MVP never sends a customer-facing message. “Approve” records a local review decision only. Safety-related messages are always marked Critical and require a human. Billing and service complaints are prioritized for agent review.

## Data handling

- Demo tickets are synthetic.
- Uploaded ticket content is processed in the running Streamlit session.
- No database or durable ticket storage is configured.
- Do not upload real customer personal, financial, or sensitive data to this demo.

## Future model adapter

An optional LLM adapter should return a validated schema, cite only supplied policy snippets, abstain when evidence is missing, and fall back to deterministic triage on timeout or invalid output. API credentials must be stored in deployment secrets, never in source control.

## Production gaps

Authentication, role-based access, tenant isolation, encrypted persistence, retention/deletion controls, audit storage, rate limiting, monitoring, and approved CRM/messaging integrations are not part of this portfolio MVP.
