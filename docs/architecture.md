# Architecture and decision boundaries

## Orchestrated support workflow

```text
Customer message
      |
      v
Intake Agent
      | normalized ticket fields
      v
Triage Agent (deterministic rules)
      | intent / priority / sentiment / reasons
      v
Knowledge Agent (deterministic keyword retrieval)
      | cited demo policy OR explicit abstention
      v
Response Agent
      | local draft OR optional validated LLM-assisted draft
      v
Safety & Governance Agent
      | risk flags / review reasons
      v
Mandatory human review
      | edit / approve locally / escalate
      v
Session audit trail
```

## Agent boundaries

The "agents" in this portfolio build are specialist software stages coordinated by a deterministic orchestrator. They are not represented as five independent autonomous LLMs.

- **Intake Agent:** records normalized ticket metadata and message dimensions.
- **Triage Agent:** calls the existing deterministic classifier. Priority and safety routing remain authoritative.
- **Knowledge Agent:** retrieves a synthetic policy article using keyword overlap, exposes the source ID and matched terms, or abstains.
- **Response Agent:** uses the existing conservative local draft by default. If configured, the existing optional LLM adapter can propose an editable draft; invalid output falls back locally.
- **Safety & Governance Agent:** checks for selected sensitive-data and unverified-promise patterns, records review reasons, and always sets `can_send_automatically=false`.

## Human approval invariant

No agent can approve a ticket or send a customer message. Every workflow result requires human approval. Critical safety cases receive an explicit safety escalation reason. A missing policy match is not filled with invented policy content.

## SLA timestamp provenance

Bundled synthetic demo tickets receive session-relative timestamps. Imported queues use only an explicit timezone-aware `received_at_utc` field. Missing, invalid, or timezone-naive values remain Unknown. Demo response targets are illustrative, not contractual.

## Why deterministic orchestration first?

The orchestration stages are inspectable and repeatable. This creates a baseline for evaluation before introducing more autonomous or probabilistic components. The optional LLM is limited to response drafting; it cannot change the deterministic triage result, policy retrieval result, or governance gate.

## Data handling

- Demo tickets and policy articles are synthetic.
- Uploaded ticket content is processed in the running Streamlit session.
- No database or durable ticket storage is configured.
- Do not upload real customer personal, financial, or sensitive data to this demo.

## Production gaps

Authentication, role-based access, tenant isolation, encrypted persistence, retention/deletion controls, durable audit storage, rate limiting, monitoring, policy versioning/approval, business-hour calendars, and approved CRM/messaging integrations are not part of this portfolio MVP.


## Agent workflow evaluation

`agent_evaluation.py` runs the five-stage orchestrator against a hand-labelled synthetic CSV. It reports:
- Priority classification accuracy.
- Exact policy retrieval accuracy, including expected abstentions.
- Safety-case recall and sensitive-data-pattern recall.
- Human approval gate violations (the expected value is zero).
- Per-case outcomes and draft source.

The evaluation deliberately uses the deterministic local draft path and does not invoke an external LLM. The dataset is a small regression suite, not a representative sample of real customer interactions. Its metrics must not be interpreted as production accuracy, fairness, calibration, or a service-level guarantee.


## Agent observability and replay

`observability.py` wraps each workflow invocation with a run ID, optional parent run ID for replay, UTC start/completion times, wall-clock duration, status, stage status/summary sequence, governance outcome, and a SHA-256 fingerprint of the structured workflow result.

The telemetry record deliberately excludes raw ticket message and subject content. Replay requires a separate ticket snapshot stored only in the active Streamlit session. Resetting or ending the session loses the snapshot and history. No database or durable audit store is configured.

Replay executes the workflow again; it is not a time-travel restoration of external state. If an optional LLM provider is enabled, model output may differ between runs. Fingerprints support comparison, not proof of semantic equivalence. Stage timeline entries show execution order and status; duration is measured for the complete workflow, not fabricated per stage.

Failed invocations are captured as failed run records with the exception type only; exception text is intentionally omitted from telemetry. The workflow remains human-gated and cannot send a customer message.
