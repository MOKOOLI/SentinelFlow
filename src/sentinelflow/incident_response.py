"""Human-led incident response playbooks for reviewed risk cases.

This module produces guidance only. It never disables accounts, changes access,
sends notifications, contacts customers, or executes external actions.
"""
from __future__ import annotations

from dataclasses import dataclass

from sentinelflow.risk_cases import RiskCase


@dataclass(frozen=True, slots=True)
class ResponseStep:
    key: str
    title: str
    instruction: str
    owner: str


@dataclass(frozen=True, slots=True)
class ResponsePlan:
    case_id: str
    severity: str
    title: str
    priority: str
    steps: tuple[ResponseStep, ...]
    automation_enabled: bool = False


_HIGH_STEPS = (
    ResponseStep("validate", "Validate the signal", "Confirm the finding against the source audit events and check for duplicate or expected administrative activity.", "Security analyst"),
    ResponseStep("commander", "Assign an incident lead", "Name one accountable incident lead and record the investigation owner in the case.", "Security lead"),
    ResponseStep("preserve", "Preserve evidence", "Retain the relevant tenant audit-event references and timestamps under the organization's evidence-retention policy.", "Security analyst"),
    ResponseStep("scope", "Assess scope and impact", "Review affected roles, resources and recent changes within the tenant. Do not infer compromise from a rule score alone.", "Incident lead"),
    ResponseStep("containment_review", "Review containment options", "If evidence supports it, request an authorized administrator to review session revocation or access changes through the identity provider. No action is performed here.", "Tenant administrator"),
    ResponseStep("communicate", "Coordinate response", "Use the organization's approved internal incident channel. Do not include secrets or customer message content in this workspace.", "Incident lead"),
    ResponseStep("closeout", "Document decision and follow-up", "Record the rationale, owner, evidence references and follow-up tasks in the case before resolving it.", "Case reviewer"),
)

_MEDIUM_STEPS = (
    ResponseStep("validate", "Validate the signal", "Check the underlying audit events and confirm the activity is not an approved operational change.", "Security analyst"),
    ResponseStep("scope", "Review related activity", "Check for related events in the same tenant and document the time window reviewed.", "Security analyst"),
    ResponseStep("owner", "Assign an accountable reviewer", "Assign the case to an active member of the organization and set its status to investigating.", "Case reviewer"),
    ResponseStep("closeout", "Record disposition", "Document the evidence and rationale, then resolve or escalate the case as appropriate.", "Case reviewer"),
)


def build_response_plan(case: RiskCase) -> ResponsePlan | None:
    """Return a deterministic human-led plan for an active case, or None if closed."""
    if case.status in {"resolved", "false_positive"}:
        return None
    severity = str(case.severity).lower()
    if severity == "high":
        return ResponsePlan(
            case_id=case.id,
            severity=severity,
            title=case.title,
            priority="P1",
            steps=_HIGH_STEPS,
        )
    if severity in {"medium", "low"}:
        return ResponsePlan(
            case_id=case.id,
            severity=severity,
            title=case.title,
            priority="P2" if severity == "medium" else "P3",
            steps=_MEDIUM_STEPS,
        )
    return ResponsePlan(
        case_id=case.id,
        severity=severity,
        title=case.title,
        priority="Review",
        steps=_MEDIUM_STEPS,
    )


def rank_active_cases(cases: tuple[RiskCase, ...] | list[RiskCase]) -> tuple[RiskCase, ...]:
    """Return open cases ordered by severity, score, then most recently updated."""
    active = [case for case in cases if case.status not in {"resolved", "false_positive"}]
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    return tuple(sorted(
        active,
        key=lambda case: (
            severity_rank.get(str(case.severity).lower(), 3),
            -int(case.risk_score),
            -case.updated_at.timestamp(),
        ),
    ))


def summarize_queue(cases: tuple[RiskCase, ...] | list[RiskCase]) -> dict[str, int]:
    """Summarize active queue counts without mutating case records."""
    active = rank_active_cases(cases)
    return {
        "active": len(active),
        "high": sum(str(case.severity).lower() == "high" for case in active),
        "medium": sum(str(case.severity).lower() == "medium" for case in active),
        "low": sum(str(case.severity).lower() == "low" for case in active),
        "unassigned": sum(case.assigned_to is None for case in active),
        "investigating": sum(case.status == "investigating" for case in active),
    }
