"""Correlate related tenant audit signals into one analyst-review incident.

This is deterministic event correlation, not an attack attribution engine.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sentinelflow.threat_detection import DetectionEvent

MAX_SCAN_ROWS = 5_000
CORRELATION_WINDOW = timedelta(hours=24)
DENIAL_WINDOW = timedelta(minutes=15)
INVITATION_WINDOW = timedelta(minutes=60)
DENIAL_THRESHOLD = 5
INVITATION_THRESHOLD = 8

_PRIVILEGE_EVENTS = frozenset({
    "member_role_changed",
    "member_suspended",
    "member_reactivated",
    "owner_transferred",
})


@dataclass(frozen=True, slots=True)
class CorrelatedIncident:
    finding_key: str
    rule_id: str
    title: str
    severity: str
    score: int
    actor_ref: str
    detected_at: datetime
    event_count: int
    explanation: str
    recommended_action: str
    signal_families: tuple[str, ...]
    signal_counts: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class CorrelationSnapshot:
    scanned_events: int
    actors_reviewed: int
    sample_limited: bool
    incidents: tuple[CorrelatedIncident, ...]
    generated_at: datetime


def _max_events_in_window(events: list[DetectionEvent], event_type: str, width: timedelta) -> int:
    timestamps = sorted(
        event.occurred_at.astimezone(timezone.utc)
        for event in events if event.event_type == event_type
    )
    left = 0
    maximum = 0
    for right, timestamp in enumerate(timestamps):
        while timestamps[left] < timestamp - width:
            left += 1
        maximum = max(maximum, right - left + 1)
    return maximum


def correlate_security_events(
    events: Iterable[DetectionEvent],
    *,
    now: datetime | None = None,
    sample_limit: int = MAX_SCAN_ROWS,
) -> CorrelationSnapshot:
    """Combine independent actor-level signals from a rolling 24-hour window.

    A sample at the query cap is treated as potentially truncated and all
    correlation results are suppressed rather than using incomplete evidence.
    """
    if isinstance(sample_limit, bool) or not 1 <= sample_limit <= MAX_SCAN_ROWS:
        raise ValueError("Correlation scan limit must be between 1 and 5000.")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        raise ValueError("Reference time must be timezone-aware.")
    reference = reference.astimezone(timezone.utc)
    rows = tuple(events)
    if len(rows) >= sample_limit:
        return CorrelationSnapshot(
            scanned_events=len(rows),
            actors_reviewed=0,
            sample_limited=True,
            incidents=(),
            generated_at=reference,
        )

    start = reference - CORRELATION_WINDOW
    by_actor: dict[str, list[DetectionEvent]] = defaultdict(list)
    for event in rows:
        if not isinstance(event.actor_ref, str) or not event.actor_ref.strip():
            continue
        if event.occurred_at.tzinfo is None:
            continue
        occurred = event.occurred_at.astimezone(timezone.utc)
        if start <= occurred <= reference:
            by_actor[event.actor_ref].append(event)

    incidents: list[CorrelatedIncident] = []
    for actor, actor_events in by_actor.items():
        denials = _max_events_in_window(actor_events, "resource_access_denied", DENIAL_WINDOW)
        invites = _max_events_in_window(actor_events, "member_invited", INVITATION_WINDOW)
        privilege_events = [
            event for event in actor_events if event.event_type in _PRIVILEGE_EVENTS
        ]
        owner_transfers = sum(event.event_type == "owner_transferred" for event in privilege_events)

        counts: list[tuple[str, int]] = []
        if denials >= DENIAL_THRESHOLD:
            counts.append(("access_denial_burst", denials))
        if invites >= INVITATION_THRESHOLD:
            counts.append(("invitation_burst", invites))
        if privilege_events:
            counts.append(("privilege_or_membership_change", len(privilege_events)))

        if len(counts) < 2:
            continue

        families = tuple(name for name, _ in counts)
        family_set = set(families)
        high = (
            ("access_denial_burst" in family_set and "privilege_or_membership_change" in family_set)
            or (owner_transfers > 0 and len(families) >= 2)
        )
        severity = "high" if high else "medium"
        score = 90 if high else 75
        count_total = sum(value for _, value in counts)
        family_labels = ", ".join(f"{name.replace('_', ' ')} ({count})" for name, count in counts)
        explanation = (
            f"Within the same rolling 24-hour period, one pseudonymous actor generated "
            f"multiple distinct security signal families: {family_labels}. "
            "These signals are correlated by actor and time only; the relationship does not prove malicious intent."
        )
        incidents.append(CorrelatedIncident(
            finding_key=f"CORRELATED_SECURITY_ACTIVITY:{actor}:{reference.strftime('%Y%m%d')}",
            rule_id="CORRELATED_SECURITY_ACTIVITY",
            title="Correlated security activity",
            severity=severity,
            score=score,
            actor_ref=actor,
            detected_at=reference,
            event_count=count_total,
            explanation=explanation,
            recommended_action=(
                "Review the underlying tenant audit-event sequence, validate the operational change request, "
                "and escalate to the security owner if the sequence is not authorized."
            ),
            signal_families=families,
            signal_counts=tuple(counts),
        ))

    incidents.sort(key=lambda item: (item.score, item.event_count), reverse=True)
    return CorrelationSnapshot(
        scanned_events=len(rows),
        actors_reviewed=len(by_actor),
        sample_limited=False,
        incidents=tuple(incidents),
        generated_at=reference,
    )
