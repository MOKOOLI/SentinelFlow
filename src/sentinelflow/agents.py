"""Auditable multi-step support workflow orchestration.

The agents in this portfolio demo are explicit software stages, not autonomous
LLM instances. Triage, retrieval, and governance are deterministic. Only the
response-drafting stage may call the existing optional LLM adapter.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sentinelflow.engine import Ticket, classify_ticket, draft_response
from sentinelflow.knowledge import build_policy_context, retrieve_policy
from sentinelflow.llm_assist import generate_assisted_draft


@dataclass(frozen=True)
class AgentStep:
    agent: str
    status: str
    summary: str
    evidence: tuple[str, ...]
    output: dict[str, Any]


@dataclass(frozen=True)
class WorkflowResult:
    ticket_id: str
    intent: str
    priority: str
    sentiment: str
    draft: str
    draft_source: str
    policy_id: str | None
    human_review_required: bool
    can_send_automatically: bool
    review_reasons: tuple[str, ...]
    risk_flags: tuple[str, ...]
    steps: tuple[AgentStep, ...]


SENSITIVE_TERMS = (
    "password", "passcode", "credit card", "card number",
    "bank account", "social security", "passport number",
)
UNVERIFIED_PROMISES = (
    "refund has been processed", "refund is guaranteed",
    "we guarantee", "appointment is confirmed",
    "delivery will arrive tomorrow", "your order has shipped",
)


def _risk_review(ticket: Ticket, draft: str, priority: str) -> tuple[list[str], list[str]]:
    """Return explicit risk flags and human-review reasons; never authorize sending."""
    lowered_message = f"{ticket.subject} {ticket.message}".lower()
    lowered_draft = draft.lower()
    flags: list[str] = []
    reasons = ["Customer-facing communication always requires human approval in this demo."]

    if priority == "Critical":
        flags.append("Critical safety-related ticket")
        reasons.append("Safety-related cases require immediate qualified human review.")

    if any(term in lowered_message for term in SENSITIVE_TERMS):
        flags.append("Potentially sensitive information mentioned")
        reasons.append("Verify data minimization and use an approved secure channel.")

    matched_promises = [term for term in UNVERIFIED_PROMISES if term in lowered_draft]
    if matched_promises:
        flags.append("Potential unverified commitment in draft")
        reasons.append("Remove or verify commitments before approval.")

    return flags, reasons


def run_agent_workflow(
    ticket: Ticket,
    *,
    api_key: str | None = None,
    model: str = "gpt-4.1-mini",
    client: Any = None,
    knowledge_path: str | Path | None = None,
) -> WorkflowResult:
    """Run a deterministic, auditable sequence with an optional draft model."""
    steps: list[AgentStep] = []

    intake = {
        "ticket_id": ticket.ticket_id,
        "channel": ticket.channel,
        "status": ticket.status,
        "subject_length": len(ticket.subject),
        "message_length": len(ticket.message),
    }
    steps.append(AgentStep(
        agent="Intake Agent",
        status="complete",
        summary="Ticket normalized for downstream analysis.",
        evidence=("Ticket fields received from the current review session.",),
        output=intake,
    ))

    triage = classify_ticket(ticket)
    steps.append(AgentStep(
        agent="Triage Agent",
        status="complete",
        summary=f"{triage.intent} · {triage.priority} priority · {triage.sentiment} sentiment.",
        evidence=tuple(triage.reasons),
        output={
            "intent": triage.intent,
            "priority": triage.priority,
            "sentiment": triage.sentiment,
            "heuristic_score": triage.confidence,
            "recommended_action": triage.recommended_action,
        },
    ))

    policy = retrieve_policy(
        ticket.subject,
        ticket.message,
        knowledge_path=knowledge_path,
    )
    if policy:
        policy_status = "matched"
        policy_evidence = (
            f"{policy['policy_id']} · {policy['title']} · {policy['section']}",
            f"Matched keywords: {', '.join(policy['matched_terms'])}",
            "Keyword coverage is a retrieval heuristic, not semantic confidence.",
        )
        policy_output = {
            "policy_id": policy["policy_id"],
            "title": policy["title"],
            "section": policy["section"],
            "matched_terms": policy["matched_terms"],
            "keyword_coverage": policy["score"],
            "response_guidance": policy["response_guidance"],
        }
    else:
        policy_status = "abstained"
        policy_evidence = ("No sufficiently relevant demo policy was found; no policy guidance will be inferred.",)
        policy_output = {"policy_id": None, "keyword_coverage": None}
    steps.append(AgentStep(
        agent="Knowledge Agent",
        status=policy_status,
        summary="Retrieved a traceable policy source." if policy else "Abstained because no relevant policy source was found.",
        evidence=policy_evidence,
        output=policy_output,
    ))

    draft_result = generate_assisted_draft(
        ticket,
        triage,
        api_key,
        model=model,
        client=client,
    )
    draft = draft_result.text
    if policy:
        draft = f"{draft}{build_policy_context(policy)}"
    steps.append(AgentStep(
        agent="Response Agent",
        status="complete" if draft_result.source.startswith("AI-assisted") else "fallback",
        summary=f"Prepared an editable draft using {draft_result.source}.",
        evidence=(
            "Draft uses the supplied ticket and deterministic triage only.",
            "Any policy reference is explicitly labelled for reviewer consideration.",
            draft_result.warning or "No provider warning.",
        ),
        output={"source": draft_result.source, "draft_length": len(draft)},
    ))

    risk_flags, review_reasons = _risk_review(ticket, draft, triage.priority)
    steps.append(AgentStep(
        agent="Safety & Governance Agent",
        status="review_required" if risk_flags else "human_approval_required",
        summary="Human review is mandatory; automatic sending is disabled.",
        evidence=tuple(risk_flags or ["No additional deterministic risk pattern detected."]),
        output={
            "human_review_required": True,
            "can_send_automatically": False,
            "risk_flags": risk_flags,
            "review_reasons": review_reasons,
        },
    ))

    return WorkflowResult(
        ticket_id=ticket.ticket_id,
        intent=triage.intent,
        priority=triage.priority,
        sentiment=triage.sentiment,
        draft=draft,
        draft_source=draft_result.source,
        policy_id=policy["policy_id"] if policy else None,
        human_review_required=True,
        can_send_automatically=False,
        review_reasons=tuple(review_reasons),
        risk_flags=tuple(risk_flags),
        steps=tuple(steps),
    )


def workflow_as_dict(result: WorkflowResult) -> dict[str, Any]:
    """Serialize a workflow result for an audit event or a UI view."""
    return asdict(result)
