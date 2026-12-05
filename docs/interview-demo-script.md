# SentinelFlow — Interview Demo Script

## Opening (20 seconds)

"SentinelFlow is an AI-assisted support operations prototype. The goal is to turn incoming customer messages into prioritized, explainable, human-reviewed work — without allowing an unchecked model to send customer communications."

## Executive overview (30 seconds)

Show the five stages and explain the three value hypotheses: agent capacity, service consistency, and risk control. Point out that the calculator is an illustrative scenario, not measured ROI.

## Command center and review (60 seconds)

Show the synthetic queue. Open a safety-related ticket and explain why it receives critical priority. Demonstrate the editable response and human decision. Say explicitly that no message is sent externally.

## Knowledge and orchestration (60 seconds)

Show a policy retrieval with source attribution, then a no-match abstention. Run the five-stage workflow and inspect each specialist stage. Clarify that these are coordinated deterministic software stages; only the response draft can optionally use an LLM.

## Evaluation (45 seconds)

Open Agent evaluation. Explain that the hand-labelled cases are synthetic regression scenarios. Highlight safety recall, sensitive-data checks, policy abstention, and the human-gate invariant. Do not describe the dataset as representative production accuracy.

## Observability and replay (35 seconds)

Open Agent observability. Inspect the run ID, status, duration, stage trace, and output fingerprint. Replay a run and explain that both history and replay snapshots are session-only.

## Close (20 seconds)

"The value I bring is the ability to translate an operational problem into a controlled AI workflow, define how it should be evaluated, and direct iterative implementation. I have kept the prototype honest about what is and is not production-ready. The next step would be a secure sandbox integration and a measured pilot with agreed business KPIs."

## Questions to be ready for

- **Why deterministic triage?** It provides a transparent baseline and protects priority decisions from uncontrolled model variance.
- **Why abstention?** A missing policy match should trigger human research, not a fabricated answer.
- **Why no auto-send?** The prototype prioritizes human accountability until policy, quality, and authorization controls are proven.
- **How would you measure value?** Baseline and pilot comparisons for handling time, first-response quality, escalation precision, reopen rate, customer satisfaction, and safety misses.
- **What is missing for production?** Identity, permissions, tenant isolation, durable audit storage, approved integrations, policy governance, monitoring, and security review.
