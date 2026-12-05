"""Privacy-minimized, session-scoped governance metrics for AI investigation runs.

Only operational metadata is retained. Model-generated text, case identifiers,
actor references, evidence contents, and customer data are never recorded here.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Iterable
from uuid import uuid4

_REVIEW_STATES = {"pending", "verified", "needs_revision", "rejected"}


@dataclass(frozen=True, slots=True)
class GovernanceRun:
    run_id: str
    created_at_utc: str
    model: str
    latency_ms: float
    input_tokens: int | None
    output_tokens: int | None
    evidence_count: int
    finding_count: int
    cited_finding_count: int
    cited_evidence_count: int
    review_status: str = "pending"


def record_governance_run(result, *, evidence_count: int, now: datetime | None = None) -> GovernanceRun:
    """Create a metadata-only record; never copy generated text or case context."""
    if not isinstance(evidence_count, int) or evidence_count < 0:
        raise ValueError("Evidence count must be a non-negative integer.")
    findings = tuple(result.findings)
    cited_findings = sum(bool(tuple(item.get("evidence_refs", ()))) for item in findings)
    cited_refs = {
        ref
        for item in findings
        for ref in tuple(item.get("evidence_refs", ()))
        if isinstance(ref, str)
    }
    if any(not isinstance(value, int) or value < 0 for value in (result.input_tokens, result.output_tokens) if value is not None):
        raise ValueError("Token usage must be non-negative integers.")
    latency = float(result.latency_ms)
    if latency < 0:
        raise ValueError("Latency must be non-negative.")
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return GovernanceRun(
        run_id=uuid4().hex[:12],
        created_at_utc=stamp.isoformat(),
        model=str(result.provider_model)[:80],
        latency_ms=round(latency, 3),
        input_tokens=result.input_tokens,
        output_tokens=result.output_tokens,
        evidence_count=evidence_count,
        finding_count=len(findings),
        cited_finding_count=cited_findings,
        cited_evidence_count=min(evidence_count, len(cited_refs)),
    )


def set_review_status(runs: Iterable[GovernanceRun], run_id: str, decision: str) -> tuple[GovernanceRun, ...]:
    """Update a human review label without storing reviewer notes or generated content."""
    if decision not in _REVIEW_STATES - {"pending"}:
        raise ValueError("Unsupported human review decision.")
    found = False
    updated = []
    for run in runs:
        if run.run_id == run_id:
            found = True
            updated.append(replace(run, review_status=decision))
        else:
            updated.append(run)
    if not found:
        raise ValueError("Governance run was not found in this session.")
    return tuple(updated)


def summarize_governance_runs(runs: Iterable[GovernanceRun]) -> dict:
    items = tuple(runs)
    total = len(items)
    findings = sum(item.finding_count for item in items)
    cited_findings = sum(item.cited_finding_count for item in items)
    evidence = sum(item.evidence_count for item in items)
    cited_evidence = sum(item.cited_evidence_count for item in items)
    reviewed = sum(item.review_status != "pending" for item in items)
    tokens = [
        item.input_tokens + item.output_tokens
        for item in items
        if item.input_tokens is not None and item.output_tokens is not None
    ]
    return {
        "total_runs": total,
        "pending_reviews": total - reviewed,
        "verified_runs": sum(item.review_status == "verified" for item in items),
        "needs_revision_runs": sum(item.review_status == "needs_revision" for item in items),
        "rejected_runs": sum(item.review_status == "rejected" for item in items),
        "average_latency_ms": round(sum(item.latency_ms for item in items) / total, 2) if total else None,
        "total_tokens": sum(tokens) if tokens else None,
        "token_measured_runs": len(tokens),
        "finding_citation_rate": cited_findings / findings if findings else None,
        "evidence_coverage_rate": cited_evidence / evidence if evidence else None,
        "human_review_rate": reviewed / total if total else None,
    }
