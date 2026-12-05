"""Evidence-grounded investigation briefs for human security analysts.

The first release is deterministic and local: it does not send tenant audit data
to an LLM or external service. It separates recorded facts from hypotheses.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sentinelflow.risk_cases import RiskCase
from sentinelflow.threat_detection import DetectionEvent

MAX_EVIDENCE_ITEMS = 100
_ALLOWED_EVENT_LABELS = {
    "resource_access_denied": "Resource access denied",
    "member_invited": "Member invitation created",
    "member_role_changed": "Member role changed",
    "member_suspended": "Member suspended",
    "member_reactivated": "Member reactivated",
    "owner_transferred": "Organization ownership transferred",
}


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    occurred_at: datetime
    event_label: str
    safe_details: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class InvestigationBrief:
    case_ref: str
    title: str
    severity: str
    risk_score: int
    status: str
    actor_ref: str
    detected_at: datetime
    window_start: datetime
    evidence: tuple[EvidenceItem, ...]
    evidence_truncated: bool
    source_scan_limited: bool
    observed_facts: tuple[str, ...]
    hypotheses_to_validate: tuple[str, ...]
    analyst_questions: tuple[str, ...]
    recommended_steps: tuple[str, ...]
    limitations: tuple[str, ...]


def build_investigation_brief(
    case: RiskCase,
    events: Iterable[DetectionEvent],
    *,
    source_scan_limited: bool = False,
    generated_at: datetime | None = None,
    max_evidence: int = MAX_EVIDENCE_ITEMS,
) -> InvestigationBrief:
    """Build a bounded brief from same-actor allowlisted events around a case."""
    if isinstance(max_evidence, bool) or not 1 <= max_evidence <= MAX_EVIDENCE_ITEMS:
        raise ValueError("Evidence limit must be between 1 and 100.")
    now = generated_at or datetime.now(timezone.utc)
    if now.tzinfo is None or case.detected_at.tzinfo is None:
        raise ValueError("Investigation timestamps must be timezone-aware.")

    end = min(now, case.detected_at)
    start = end - timedelta(hours=24)
    matching = []
    for event in events:
        if (
            event.actor_ref == case.actor_ref
            and event.occurred_at.tzinfo is not None
            and start <= event.occurred_at <= end
            and event.event_type in _ALLOWED_EVENT_LABELS
        ):
            safe_details = tuple(
                (key, value)
                for key, value in event.details.items()
                if key in {"from_role", "to_role", "role"}
                and isinstance(value, str)
                and len(value) <= 32
            )
            matching.append(EvidenceItem(
                occurred_at=event.occurred_at,
                event_label=_ALLOWED_EVENT_LABELS[event.event_type],
                safe_details=safe_details,
            ))
    matching.sort(key=lambda item: item.occurred_at)
    truncated = len(matching) > max_evidence
    evidence = tuple(matching[-max_evidence:])

    families = sorted({item.event_label for item in evidence})
    facts = [
        f"The case is recorded as {case.severity.upper()} severity with a rule score of {case.risk_score}/100.",
        f"The case status is {case.status.replace('_', ' ')}.",
        f"The case is associated with pseudonymous actor reference {case.actor_ref}.",
        f"{len(evidence)} allowlisted event(s) from that actor are visible in the selected 24-hour review window.",
    ]
    if families:
        facts.append("Recorded event families in the window: " + ", ".join(families) + ".")
    else:
        facts.append("No matching allowlisted events were found in this window; this does not establish that no activity occurred.")

    hypotheses = (
        "The activity may reflect an approved administrative task; verify the change request and its approver.",
        "The activity may reflect legitimate operational troubleshooting; compare it with the organization's change calendar.",
        "If the actor does not recognize the activity, independently validate the identity-provider session and access history.",
    )
    questions = (
        "Was this activity expected, approved, and performed within the actor's assigned responsibilities?",
        "Do the source audit records and the organization's change-management records agree?",
        "Are there related events outside this 24-hour window or in identity-provider/device telemetry not available here?",
        "Has an incident owner reviewed the evidence and recorded a disposition?",
    )
    steps = (
        "Preserve the case reference, event timestamps, and relevant audit evidence under the organization's retention policy.",
        "Validate the event sequence with an authorized administrator using the source system.",
        "Check identity-provider and endpoint telemetry separately; those sources are not connected to this report.",
        "Record the review rationale and any approved follow-up in the case-management workflow.",
    )
    limitations = [
        "This brief is deterministic and evidence-grounded; it is not an LLM-generated verdict or an attack attribution.",
        "Events are grouped by a pseudonymous actor reference and time window; temporal proximity does not prove causation.",
        "Only existing tenant audit events and allowlisted event fields are considered; no customer content or raw identities are included.",
    ]
    if source_scan_limited:
        limitations.append("The source scan reached its row limit. Evidence coverage may be incomplete; do not treat missing events as evidence of absence.")
    if truncated:
        limitations.append(f"Only the latest {max_evidence} matching events are shown; additional matching evidence was omitted from this brief.")
    return InvestigationBrief(
        case_ref=case.id[:12], title=case.title, severity=case.severity,
        risk_score=case.risk_score, status=case.status, actor_ref=case.actor_ref,
        detected_at=case.detected_at, window_start=start, evidence=evidence,
        evidence_truncated=truncated, source_scan_limited=source_scan_limited,
        observed_facts=tuple(facts), hypotheses_to_validate=hypotheses,
        analyst_questions=questions, recommended_steps=steps,
        limitations=tuple(limitations),
    )


def render_brief_markdown(brief: InvestigationBrief) -> str:
    """Render a portable Markdown brief without raw identifiers or free-text notes."""
    lines = [
        "# Security Investigation Brief",
        "",
        f"- Case reference: {brief.case_ref}",
        f"- Finding: {brief.title}",
        f"- Severity / rule score: {brief.severity.upper()} / {brief.risk_score}/100",
        f"- Status: {brief.status}",
        f"- Pseudonymous actor: {brief.actor_ref}",
        f"- Detected: {brief.detected_at.isoformat()}",
        f"- Evidence window start: {brief.window_start.isoformat()}",
        "",
        "## Observed facts",
        *[f"- {item}" for item in brief.observed_facts],
        "",
        "## Evidence timeline",
    ]
    if brief.evidence:
        lines.extend(
            f"- {item.occurred_at.isoformat()} — {item.event_label}"
            + (f" ({', '.join(f'{k}={v}' for k, v in item.safe_details)})" if item.safe_details else "")
            for item in brief.evidence
        )
    else:
        lines.append("- No matching allowlisted events in the selected window.")
    for heading, items in (
        ("Hypotheses to validate (not conclusions)", brief.hypotheses_to_validate),
        ("Analyst questions", brief.analyst_questions),
        ("Recommended human-led steps", brief.recommended_steps),
        ("Limitations", brief.limitations),
    ):
        lines.extend(["", f"## {heading}", *[f"- {item}" for item in items]])
    return "\n".join(lines) + "\n"
