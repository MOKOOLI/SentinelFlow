# SentinelFlow — AI Support Operations Platform

> Turn incoming customer messages into structured, prioritized, human-reviewed support actions.

**For hiring managers:** start with the [Employer Showcase](docs/employer-showcase.md) for the business case, architecture evidence, honest capability boundaries, and a concise interview walkthrough. The Streamlit app opens with an Executive overview designed to explain the product before diving into implementation details.

SentinelFlow is a portfolio MVP demonstrating practical AI automation and support-operations product design. It combines explainable ticket triage, response drafting, a human review desk, escalation controls, and queue analytics in a premium Streamlit workspace.

## Employer-facing product story

SentinelFlow is designed to demonstrate more than a chatbot integration: it connects workflow design, explainable decisions, grounded knowledge retrieval, human governance, evaluation, and operational observability. The Executive overview includes a clearly labelled scenario calculator; its outputs are assumptions-based planning estimates, not measured savings or ROI.

- [Employer showcase and case study](docs/employer-showcase.md)
- [4-minute interview demo script](docs/interview-demo-script.md)
- [Cross-industry operating model and pilot KPI framework](docs/industry-adaptation.md)
- [Architecture and decision boundaries](docs/architecture.md)
- [Integration readiness and deployment checklist](docs/integration-readiness.md)
- [n8n signed webhook integration guide](integrations/n8n/README.md)
- [Audit integrity and optional blockchain anchoring roadmap](docs/audit-integrity-blockchain-roadmap.md)

## Why it matters

Support teams spend time classifying messages, identifying urgent cases, writing repetitive replies, and deciding what needs a human. SentinelFlow demonstrates how those steps can be organized into one transparent workflow without handing consequential customer communication to an unchecked automation.

## Live MVP capabilities

- **Ticket intake:** synthetic sample queue plus CSV import.
- **Intent classification:** safety, service, billing, delivery, vehicle availability, appointment, and general inquiry.
- **Priority and sentiment signals:** Critical / High / Normal, with readable reasons.
- **Response drafting:** conservative editable drafts that avoid inventing account details or promises.
- **Optional LLM assistance:** when `OPENAI_API_KEY` is configured, a model can propose a structured editable draft; deterministic triage remains authoritative and failures fall back locally.
- **Human-in-the-loop review:** approve locally, edit, or escalate.
- **Operational visibility:** queue metrics, priority distribution, review decisions, and CSV triage export.
- **Triage evaluation lab:** a 15-case synthetic labelled regression set with intent accuracy, priority accuracy, safety recall, critical false-negative count, and case-by-case comparisons.
- **Policy knowledge base:** deterministic keyword retrieval over clearly synthetic policy examples, with source IDs, matched terms, reviewer-controlled draft enrichment, and abstention when no relevant source is found.
- **SLA command center:** illustrative priority-based first-response targets, breach / at-risk / on-track / unknown states, a prioritized queue, and CSV export. Missing timestamps remain unknown; bundled demo timestamps are generated per session.
- **Multi-agent orchestration:** five auditable specialist stages for intake, deterministic triage, policy retrieval, response drafting, and safety/governance review. Only the optional response stage can use the LLM adapter; automatic sending is always disabled.
- **Agent evaluation lab:** a synthetic labelled regression set measuring priority and policy accuracy, safety and sensitive-data recall, policy abstention, and human-gate invariants, with case-level CSV export.
- **Agent observability & replay:** session-scoped replay snapshots plus optional Neon-backed durable run metadata, execution history, stage status timeline, output fingerprints, failure capture, and CSV export. Durable records omit raw ticket text and drafts.
- **Integration readiness center:** safe environment-presence checks, live Neon connectivity status, webhook smoke-test prerequisites, and explicit pilot boundaries. Secret values are never displayed.
- **Optional OIDC sign-in gate:** Streamlit-native identity-provider login with session claim checks and a clearly separated tenant-authorization boundary. Configure it using `docs/oidc-login.md`.\n- **Audit integrity:** session-level SHA-256 hash chain over allowlisted audit metadata, local verification, and JSON export. This is an off-chain integrity foundation; no blockchain network or wallet is connected.
- **Audit trail:** session-level record of human decisions.
- **Safety boundary:** safety-related messages are marked Critical and directed to a qualified human.

## Demo scenarios

The included synthetic queue covers vehicle availability, service requests, delivery status, billing disputes, appointment scheduling, and safety-related reports.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
streamlit run app.py
```

## Optional AI-assisted drafting

Set these variables in your deployment environment (or local shell):

```bash
OPENAI_API_KEY=your_key
OPENAI_MODEL=gpt-4.1-mini
```

The key is optional. Without it, the local rules-based draft continues to work. The AI action only generates an editable suggestion; it cannot approve, send, or change ticket priority. Safety cases retain deterministic Critical routing, and invalid model output falls back to the local draft. Never commit a real API key.

## Architecture

```text
Customer message → Ticket normalization → Explainable triage
       → Response draft → Human review / escalation
       → Session audit trail → CSV operational report
```

See [docs/architecture.md](docs/architecture.md) for the design and safety boundaries.

## Transparency and limitations

- The current classifier is a deterministic keyword/rule engine, **not a trained ML model**.
- The confidence indicator is a heuristic, not a calibrated probability.
- The demo uses synthetic examples. Imported data is processed in the active app session.
- No customer-facing message is sent. Approval is a local review decision only.
- A provider-neutral, HMAC-signed inbound ticket webhook gateway is available as a separate API service; provider-specific OAuth/field mapping and customer sandbox configuration are still required. No CRM write-back, email, WhatsApp, or outbound messaging is enabled.
- Optional Neon persistence stores privacy-minimized workflow metadata only. OIDC login can authenticate an identity when configured, but this does not yet provision/select tenants or authorize access to tenant-owned records. The configured workspace key is not authentication or verified tenant isolation. Do not use real customer data until tenant membership is wired into every protected query and reviewed.
- Do not upload real customer personal, financial, or sensitive data.

These boundaries are explicit by design: the MVP shows a working workflow without overstating production readiness.

## Quality

Run the unit tests:

```bash
PYTHONPATH=src pytest -q
```

GitHub Actions runs the test suite on pushes to main / feature branches and pull requests to main.

## Roadmap

- [x] Optional LLM adapter with structured output checks and deterministic fallback
- [x] Synthetic triage evaluation harness and safety regression checks
- [x] Demo policy retrieval with source attribution and safe abstention (synthetic content only)
- [x] Demo SLA deadline calculations with explicit timestamp provenance and unknown-state handling
- [x] Auditable multi-stage agent orchestration with a mandatory human approval gate
- [x] Synthetic agent evaluation lab with safety, policy, privacy-pattern, abstention, and governance metrics
- [x] Session-scoped agent run observability, failure capture, output fingerprints, and replay
- [ ] Business-hours calendars, holiday rules, SLA pause/resume events, and approved contractual targets
- [ ] Production policy ingestion, versioning, access control, and approval workflow
- [x] Privacy-minimizing persistent workflow-run metadata in Neon (when DATABASE_URL is configured)
- [x] Optional OIDC login gate and identity-claim sanity checks
- [ ] OIDC user provisioning, tenant selection, server-side role enforcement on all routes, and verified tenant isolation
- [x] Neon tenant schema and row-level security foundation (runtime-role switch complete; app-level tenant context integration remains)
- [x] Session-level audit hash chain, verification, and privacy-minimized export\n- [ ] Optional external anchoring of audit chain roots on a selected blockchain network\n- [ ] CRM, email, and messaging connectors behind explicit authorization
- [ ] Monitoring, evaluation dataset, and triage quality metrics

## What this project demonstrates

AI workflow design · Python · Streamlit · explainable automation · customer-support operations · human-in-the-loop controls · safety-aware routing · product architecture · evaluation design · operational observability · test-driven development

---

**Author:** Mohsen Koolivand  
**Repository:** [MOKOOLI/SentinelFlow](https://github.com/MOKOOLI/SentinelFlow)


## Import validation and safe rendering

The demo CSV importer enforces a 5 MB upload ceiling, a 500-ticket row limit,
required non-empty fields, per-field length limits, and unique ticket IDs.
Unknown ticket statuses are normalized to `Open`. Customer-provided ticket
fields are HTML-escaped before being inserted into the custom review card.

These controls improve the safety of the portfolio demo; they do not make the
application suitable for production customer data. Authentication, durable
storage, tenant isolation, retention controls, and security review are still
required before handling real support records.


## Neon audit persistence

Set `DATABASE_URL` to a Neon PostgreSQL connection string and optionally set `SENTINELFLOW_WORKSPACE_ID` to a server-side workspace label. The app creates its audit table automatically. Only hashed ticket references and workflow metadata are stored; raw ticket content, customer names, drafts, and stage summaries are excluded. If the database is unavailable, workflow execution continues and persistence falls back to session-only history. See [enterprise pilot foundation](docs/enterprise-pilot-foundation.md). The workspace label is not an authentication mechanism or multi-tenant security boundary.


## Signed webhook gateway

The optional `connector_api.py` service exposes a signed inbound ticket event endpoint. It verifies HMAC-SHA256 signatures, enforces a five-minute timestamp window, validates payloads, and stores hashed event receipts in Neon for idempotency before running the existing workflow. It returns an editable draft only to the authenticated connector caller and always preserves the human approval gate. See [the integration guide](docs/signed-webhook-gateway.md) for request headers and a synthetic example. This is a provider-neutral gateway, not a completed vendor-specific CRM integration.
