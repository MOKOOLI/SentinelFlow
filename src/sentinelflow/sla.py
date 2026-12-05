"""Transparent SLA calculations for the SentinelFlow demo.

Targets are illustrative demo thresholds, not contractual service commitments.
Missing or invalid timestamps are reported as unknown rather than inferred.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

SLA_TARGETS = {"Critical": 1, "High": 4, "Normal": 24}


def _parse_utc(value: Any) -> datetime | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def evaluate_sla(
    priority: str,
    received_at_utc: Any,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate one ticket against an illustrative first-response target."""
    received = _parse_utc(received_at_utc)
    if received is None or priority not in SLA_TARGETS:
        return {
            "status": "Unknown",
            "received_at_utc": None,
            "target_hours": SLA_TARGETS.get(priority),
            "due_at_utc": None,
            "elapsed_minutes": None,
            "remaining_minutes": None,
            "progress_pct": None,
        }

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)
    target = timedelta(hours=SLA_TARGETS[priority])
    due = received + target
    elapsed = max((current - received).total_seconds() / 60, 0)
    remaining = (due - current).total_seconds() / 60
    progress = min(max(elapsed / (target.total_seconds() / 60) * 100, 0), 100)

    if remaining <= 0:
        status = "Breached"
    elif remaining <= min(60, target.total_seconds() / 60 * 0.25):
        status = "At risk"
    else:
        status = "On track"

    return {
        "status": status,
        "received_at_utc": received,
        "target_hours": SLA_TARGETS[priority],
        "due_at_utc": due,
        "elapsed_minutes": round(elapsed, 1),
        "remaining_minutes": round(remaining, 1),
        "progress_pct": round(progress, 1),
    }


def build_sla_rows(
    tickets: list[dict[str, Any]],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Evaluate queue rows and sort actionable risk before unknown/on-track."""
    rank = {"Breached": 0, "At risk": 1, "On track": 2, "Unknown": 3}
    rows = []
    for ticket in tickets:
        result = evaluate_sla(
            str(ticket.get("priority", "")),
            ticket.get("received_at_utc"),
            now=now,
        )
        rows.append({**ticket, **result})
    return sorted(
        rows,
        key=lambda row: (
            rank[row["status"]],
            row["remaining_minutes"] if row["remaining_minutes"] is not None else float("inf"),
        ),
    )
