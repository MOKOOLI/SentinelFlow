# SentinelFlow — AI Support Operations Platform

> A human-in-the-loop AI support operations workspace that turns incoming customer messages into structured, prioritized, reviewable support actions.

SentinelFlow demonstrates practical AI automation design: intake, intent classification, urgency and sentiment signals, policy-aware response drafting, human approval, escalation, and operational analytics.

## Why this project exists

Support teams lose time switching between inboxes, classifying requests, searching policies, drafting repetitive replies, and deciding what needs escalation. SentinelFlow brings those steps into one transparent workflow while keeping consequential customer communication under human control.

## Core workflow

1. **Intake** — submit a customer message or load the clearly labeled synthetic demo queue.
2. **Understand** — identify intent, sentiment, urgency, and relevant customer context.
3. **Recommend** — prepare a grounded response draft and next-best action.
4. **Review** — approve, edit, or escalate before any message is sent.
5. **Measure** — inspect queue health, resolution patterns, and automation activity.

## Initial showcase scenarios

- Vehicle availability and appointment requests
- Service and maintenance questions
- Delivery and order status
- Billing and payment concerns
- Complaints and refund requests
- Safety-related issues that must be escalated to a human

## Product principles

- Human approval before external messages are sent.
- Transparent reasons behind priority and routing decisions.
- No fabricated customer facts, policies, or promises.
- Synthetic sample data is clearly labeled.
- Optional LLM integration is configured by the operator; the demo remains usable without an API key.
- Customer data is not persisted by the demo application.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit.

## Optional AI provider

The first release includes a deterministic, inspectable rules engine so the application works without external credentials. An optional model provider can be configured later through environment variables. Never commit API keys or customer data.

## Project status

This is an actively developed portfolio MVP. The current release focuses on the end-to-end support workflow and transparent decision support. It does not connect to a real dealership CRM, email inbox, WhatsApp account, or ticketing system, and it does not send messages automatically.

## Roadmap

- [ ] Support queue and ticket detail workspace
- [ ] Explainable intent, sentiment, and urgency classification
- [ ] Editable response drafts with policy guardrails
- [ ] Human approval and escalation workflow
- [ ] Audit trail and operational analytics
- [ ] Optional LLM adapter with structured output and safe fallback
- [ ] Automated tests and CI
- [ ] CRM, email, and messaging integrations behind explicit authorization

## Built to demonstrate

AI workflow design · Python · Streamlit · automation architecture · human-in-the-loop controls · explainable routing · operational analytics · product thinking

---

**Author:** Mohsen Koolivand  
**Repository:** [MOKOOLI/SentinelFlow](https://github.com/MOKOOLI/SentinelFlow)
