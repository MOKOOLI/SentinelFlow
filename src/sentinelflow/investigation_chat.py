"""Deterministic, evidence-linked analyst Q&A over an investigation brief.

This module intentionally does not call an LLM or execute instructions from user
questions or audit data. It selects a bounded answer template and cites evidence.
"""
from __future__ import annotations

from dataclasses import dataclass

from sentinelflow.investigation_copilot import InvestigationBrief


@dataclass(frozen=True, slots=True)
class InvestigationAnswer:
    answer: str
    evidence_refs: tuple[str, ...]
    answer_type: str
    caveat: str


def answer_investigation_question(
    question: str, brief: InvestigationBrief
) -> InvestigationAnswer:
    """Answer common investigation questions using only the supplied brief."""
    if not isinstance(question, str) or not question.strip():
        raise ValueError("Question must not be empty.")
    if len(question) > 500:
        raise ValueError("Question must be 500 characters or fewer.")

    refs = tuple(f"E{index:02d}" for index in range(1, len(brief.evidence) + 1))
    normalized = question.casefold()
    evidence_summary = "; ".join(
        f"{refs[index]}: {item.occurred_at.isoformat()} — {item.event_label}"
        for index, item in enumerate(brief.evidence)
    )

    if any(term in normalized for term in ("evidence", "important", "key signal", "شواهد", "مدرک")):
        if brief.evidence:
            answer = (
                f"The brief contains {len(brief.evidence)} matching allowlisted event(s). "
                f"Recorded timeline: {evidence_summary}. "
                "These records establish that the events were logged, not why they occurred."
            )
            return InvestigationAnswer(answer, refs, "evidence_summary",
                "Confirm each event in its source system before drawing conclusions.")
        return InvestigationAnswer(
            "No matching allowlisted events are present in this brief's 24-hour window. "
            "That is not proof that no activity occurred; the source scan or event allowlist may be incomplete.",
            (), "evidence_gap",
            "Check the source coverage and other authorized telemetry.",
        )

    if any(term in normalized for term in ("missing", "unknown", "need", "more information", "کمبود", "نامشخص")):
        return InvestigationAnswer(
            "The available ledger does not establish approval context, the actor's intent, identity-provider session validity, "
            "device state, IP/network context, or related events outside the selected window. "
            "Validate the change request and approver, then compare authorized IdP and endpoint records.",
            refs, "information_gaps",
            "These data sources are not connected to this workspace.",
        )

    if any(term in normalized for term in ("report", "executive", "management", "گزارش", "مدیریتی")):
        lines = [
            f"Case {brief.case_ref}: {brief.title}.",
            f"Recorded severity: {brief.severity.upper()}, rule score {brief.risk_score}/100; status: {brief.status}.",
            f"The brief includes {len(brief.evidence)} matching allowlisted event(s) in the review window.",
        ]
        if evidence_summary:
            lines.append("Evidence references: " + evidence_summary + ".")
        lines.append("No conclusion about compromise or intent can be made from these records alone.")
        return InvestigationAnswer(" ".join(lines), refs, "management_summary",
            "This is a factual summary, not a compliance attestation or incident attribution.")

    if any(term in normalized for term in ("hypothesis", "alternative", "why", "فرضیه", "علت")):
        answer = (
            "The records do not prove a cause. Plausible explanations to validate include an approved administrative task, "
            "legitimate operational troubleshooting, or activity the actor does not recognize. "
            "Check the change request, approver, maintenance calendar, and independent identity-provider history."
        )
        return InvestigationAnswer(answer, refs, "hypotheses",
            "These are investigation hypotheses, not findings or probability estimates.")

    if any(term in normalized for term in ("next", "recommend", "action", "step", "بعدی", "اقدام")):
        return InvestigationAnswer(
            "Recommended human-led sequence: preserve the relevant audit records; verify the event sequence in the source system; "
            "check the approved change request and actor responsibilities; review IdP and endpoint telemetry independently; "
            "then record the analyst's rationale and disposition in the case workflow.",
            refs, "recommended_steps",
            "No containment, access change, notification, or case update is performed by this assistant.",
        )

    return InvestigationAnswer(
        "I can answer questions about the recorded evidence, missing information, alternative explanations, "
        "recommended review steps, or a management summary. This release uses deterministic templates rather than an LLM. "
        "Please ask about one of those areas.",
        (), "unsupported_question",
        "No inference was made because the question did not match a supported evidence-review topic.",
    )
