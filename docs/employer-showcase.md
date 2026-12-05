# SentinelFlow — Employer Showcase

## Executive summary

SentinelFlow is a portfolio MVP for AI-assisted customer-support operations. It demonstrates how unstructured support requests can be transformed into explainable, prioritized, human-reviewed work — with explicit safety controls and evaluation surfaces.

**The problem:** Support teams repeatedly classify incoming messages, identify urgent or safety-related cases, search for policy guidance, draft replies, and decide when to escalate. Poorly governed automation can amplify mistakes or send inappropriate messages.

**The approach:** A transparent five-stage workflow coordinates intake, deterministic triage, policy retrieval, response drafting, and safety/governance review. The workflow can use an optional LLM for response drafting, while triage and policy retrieval remain deterministic and inspectable.

## What a hiring manager can inspect

| Capability | Evidence in the repository | Why it matters |
|---|---|---|
| End-to-end workflow design | `src/sentinelflow/agents.py` | Turns a business process into explicit, traceable stages |
| Explainable decisioning | `src/sentinelflow/engine.py` | Makes priority and intent decisions inspectable |
| Grounded knowledge assistance | `src/sentinelflow/knowledge.py` | Cites a source or abstains instead of inventing policy |
| Human-in-the-loop governance | Agent workflow and app review pages | Keeps consequential actions under human control |
| Evaluation discipline | `src/sentinelflow/agent_evaluation.py`, `data/agent_evaluation_cases.csv` | Tests priority, policy retrieval, safety, privacy patterns, abstention, and approval invariants |
| Operational visibility | `src/sentinelflow/sla.py`, `src/sentinelflow/observability.py` | Adds queue risk views, run history, failure capture, and replay |
| Secure input handling | `src/sentinelflow/validation.py` | Adds CSV limits, field validation, duplicate detection, and safe rendering |

## Five-stage workflow

1. **Intake** — normalize ticket fields and preserve context.
2. **Triage** — classify intent, priority, sentiment, and rationale using deterministic rules.
3. **Knowledge** — retrieve a cited synthetic policy example or explicitly abstain.
4. **Response** — prepare an editable draft; optional LLM assistance is restricted to this stage.
5. **Safety & governance** — flag risk and enforce mandatory human review.

The specialist stages are coordinated software components, not five autonomous LLM agents. This distinction is intentional and documented.

## Business value hypothesis

The product targets three operational value drivers:

- **Agent capacity:** reduce repetitive classification and first-draft composition.
- **Consistency:** standardize routing and provide traceable policy references.
- **Risk control:** detect safety signals, abstain when evidence is insufficient, and prevent automatic customer messaging.

The Executive overview includes an editable scenario calculator. Its output is a planning estimate based on user-entered assumptions — **not a measured productivity result, customer outcome, or ROI claim**. A real business case would require baseline data, a controlled pilot, quality monitoring, and stakeholder approval.

## Safety and data boundaries

- All bundled tickets, evaluation cases, and policy articles are synthetic.
- The demo does not send email, WhatsApp, SMS, or CRM messages.
- Human approval is mandatory; automatic sending is disabled.
- Triage and knowledge retrieval are deterministic; optional LLM assistance is limited to editable response drafting.
- Observability history and replay snapshots are session-scoped, not durable.
- No production authentication, role-based access, tenant isolation, persistent audit database, or approved CRM connector is included.
- Do not upload real customer personal, financial, or sensitive information.

## Suggested 4-minute product walkthrough

1. **Executive overview (30 sec):** explain the support problem, five-stage design, and the clearly labelled impact scenario.
2. **Command center (30 sec):** show the synthetic queue and priority distribution.
3. **Queue & review (60 sec):** open a safety-related case, inspect the explanation, and show that the final decision stays with a human.
4. **Knowledge base (30 sec):** demonstrate source attribution and safe abstention.
5. **Agent orchestration (45 sec):** run the workflow and inspect specialist-stage outputs.
6. **Agent evaluation (45 sec):** explain the labelled synthetic regression suite and governance checks.
7. **Agent observability (30 sec):** inspect run history and replay a previous session snapshot.

## 60-second interview introduction

> I approach AI automation as an operational product-design problem, not simply a model-integration exercise. With SentinelFlow, I took a customer-support workflow and broke it into explicit stages for intake, triage, knowledge retrieval, response drafting, and safety review. I designed the system so decisions remain explainable, unsupported policy answers can abstain, and a human must approve consequential actions. I also added synthetic evaluation cases, governance checks, run observability, and replay so the workflow can be inspected and improved rather than treated as a black box. The current build is a transparent portfolio MVP; I have documented the production gaps instead of claiming integrations or results that have not been implemented. My focus is translating business needs into AI workflows, defining controls and success measures, and directing AI-assisted implementation through testable delivery.

## How to describe the project owner's contribution

A credible description is:

- Identified and framed the customer-operations problem and target workflow.
- Defined product requirements, stage boundaries, human-approval rules, and evaluation criteria.
- Directed AI-assisted implementation and iterative debugging.
- Reviewed architecture, test outcomes, workflow behaviour, and delivery boundaries.
- Prioritized operational usefulness, explainability, safety, and honest product claims.

Do not present this as evidence of independently writing every line of production-grade code. The strongest story is product direction, AI workflow design, automation architecture, evaluation thinking, and accountable delivery.

## Next production milestones

1. Add authentication, role-based access, and tenant isolation.
2. Add durable, encrypted audit storage with retention and deletion controls.
3. Integrate an approved CRM/ticketing system in a sandbox, then a controlled pilot.
4. Add business-hour calendars and contractually approved SLA policies.
5. Establish a representative, privacy-reviewed evaluation dataset and monitor quality drift.
6. Run a measured pilot comparing handling time, resolution quality, escalation precision, and customer outcomes.

