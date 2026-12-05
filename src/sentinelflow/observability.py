"""Session-scoped observability and deterministic replay for agent workflows.

Run records intentionally omit raw ticket text. A separate replay snapshot may
hold ticket fields in the active app session only; nothing is persisted.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from sentinelflow.agents import WorkflowResult, run_agent_workflow, workflow_as_dict
from sentinelflow.engine import Ticket
from sentinelflow.persistence import persist_observed_run


@dataclass(frozen=True)
class ObservedRun:
    run_id: str
    replay_of: str | None
    ticket_id: str
    started_at_utc: str
    completed_at_utc: str
    duration_ms: float
    status: str
    stage_count: int
    stage_trace: tuple[dict[str, str], ...]
    priority: str | None
    intent: str | None
    policy_id: str | None
    draft_source: str | None
    risk_flags: tuple[str, ...]
    human_review_required: bool
    can_send_automatically: bool
    output_fingerprint: str | None
    error_type: str | None = None


def make_replay_snapshot(ticket: Ticket) -> dict[str, str]:
    """Capture only the ticket fields needed to replay within the current session."""
    return {
        "ticket_id": ticket.ticket_id,
        "customer": ticket.customer,
        "channel": ticket.channel,
        "subject": ticket.subject,
        "message": ticket.message,
        "status": ticket.status,
    }


def ticket_from_snapshot(snapshot: dict[str, str]) -> Ticket:
    required = {"ticket_id", "customer", "channel", "subject", "message"}
    if not required.issubset(snapshot):
        raise ValueError("Replay snapshot is missing required ticket fields.")
    return Ticket(
        ticket_id=str(snapshot["ticket_id"]),
        customer=str(snapshot["customer"]),
        channel=str(snapshot["channel"]),
        subject=str(snapshot["subject"]),
        message=str(snapshot["message"]),
        status=str(snapshot.get("status", "Open")),
    )


def run_observed_workflow(
    ticket: Ticket,
    *,
    replay_of: str | None = None,
    api_key: str | None = None,
    model: str = "gpt-4.1-mini",
    client: Any = None,
    runner: Callable[..., WorkflowResult] = run_agent_workflow,
    clock: Callable[[], datetime] | None = None,
    timer: Callable[[], float] | None = None,
) -> tuple[ObservedRun, WorkflowResult | None]:
    now = clock or (lambda: datetime.now(timezone.utc))
    tick = timer or time.perf_counter
    started = now().astimezone(timezone.utc)
    start_tick = tick()
    run_id = uuid.uuid4().hex[:12]
    try:
        result = runner(ticket, api_key=api_key, model=model, client=client)
        finished = now().astimezone(timezone.utc)
        duration = max(0.0, (tick() - start_tick) * 1000)
        payload = workflow_as_dict(result)
        fingerprint = hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        record = ObservedRun(
            run_id=run_id,
            replay_of=replay_of,
            ticket_id=ticket.ticket_id,
            started_at_utc=started.isoformat(),
            completed_at_utc=finished.isoformat(),
            duration_ms=round(duration, 3),
            status="completed",
            stage_count=len(result.steps),
            stage_trace=tuple(
                {"agent": step.agent, "status": step.status, "summary": step.summary}
                for step in result.steps
            ),
            priority=result.priority,
            intent=result.intent,
            policy_id=result.policy_id,
            draft_source=result.draft_source,
            risk_flags=tuple(result.risk_flags),
            human_review_required=result.human_review_required,
            can_send_automatically=result.can_send_automatically,
            output_fingerprint=fingerprint,
        )
        persist_observed_run(record)
        return record, result
    except Exception as exc:
        finished = now().astimezone(timezone.utc)
        duration = max(0.0, (tick() - start_tick) * 1000)
        record = ObservedRun(
            run_id=run_id,
            replay_of=replay_of,
            ticket_id=ticket.ticket_id,
            started_at_utc=started.isoformat(),
            completed_at_utc=finished.isoformat(),
            duration_ms=round(duration, 3),
            status="failed",
            stage_count=0,
            stage_trace=(),
            priority=None,
            intent=None,
            policy_id=None,
            draft_source=None,
            risk_flags=(),
            human_review_required=True,
            can_send_automatically=False,
            output_fingerprint=None,
            error_type=type(exc).__name__,
        )
        persist_observed_run(record)
        return record, None


def observed_run_as_dict(record: ObservedRun) -> dict[str, Any]:
    return asdict(record)
