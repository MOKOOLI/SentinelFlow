"""Explainable per-actor behavioral anomaly signals over tenant audit events.

The detector compares the latest rolling 24-hour activity window with the
same actor's six preceding 24-hour windows. It is a conservative heuristic,
not an ML model, identity-risk score, or proof of malicious behavior.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sentinelflow.threat_detection import DetectionEvent

BASELINE_WINDOWS = 6
CURRENT_WINDOW = timedelta(hours=24)
BASELINE_REQUIRED_ACTIVE_WINDOWS = 3
BASELINE_REQUIRED_EVENTS = 6
MIN_CURRENT_EVENTS = 8
MIN_SURGE_MULTIPLIER = 3.0
MAX_SCAN_ROWS = 5_000


@dataclass(frozen=True, slots=True)
class BehavioralFinding:
    finding_key: str
    rule_id: str
    title: str
    severity: str
    score: int
    actor_ref: str
    detected_at: datetime
    current_event_count: int
    baseline_daily_average: float
    surge_multiplier: float
    explanation: str
    recommended_action: str


@dataclass(frozen=True, slots=True)
class BehavioralSnapshot:
    scanned_events: int
    actors_evaluated: int
    actors_without_baseline: int
    sample_limited: bool
    findings: tuple[BehavioralFinding, ...]
    generated_at: datetime


def detect_behavioral_anomalies(
    events: Iterable[DetectionEvent],
    *,
    now: datetime | None = None,
    sample_limit: int = MAX_SCAN_ROWS,
) -> BehavioralSnapshot:
    """Find sustained actor-specific activity surges against a six-day baseline.

    A sample at the query cap is treated as potentially truncated. Because
    events are loaded newest-first, the historical baseline could be missing;
    in that case no anomaly findings are emitted.
    """
    if isinstance(sample_limit, bool) or not 1 <= sample_limit <= MAX_SCAN_ROWS:
        raise ValueError("Behavioral scan limit must be between 1 and 5000.")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        raise ValueError("Reference time must be timezone-aware.")

    rows = tuple(events)
    sample_limited = len(rows) >= sample_limit
    if sample_limited:
        return BehavioralSnapshot(
            scanned_events=len(rows),
            actors_evaluated=0,
            actors_without_baseline=0,
            sample_limited=True,
            findings=(),
            generated_at=reference.astimezone(timezone.utc),
        )

    reference = reference.astimezone(timezone.utc)
    current_start = reference - CURRENT_WINDOW
    baseline_start = current_start - (BASELINE_WINDOWS * CURRENT_WINDOW)
    actor_buckets: dict[str, list[int]] = {}
    actor_current: dict[str, int] = {}

    for event in rows:
        if not isinstance(event.actor_ref, str) or not event.actor_ref.strip():
            continue
        if event.occurred_at.tzinfo is None:
            continue
        occurred = event.occurred_at.astimezone(timezone.utc)
        if occurred > reference or occurred < baseline_start:
            continue
        actor = event.actor_ref
        buckets = actor_buckets.setdefault(actor, [0] * BASELINE_WINDOWS)
        if current_start <= occurred <= reference:
            actor_current[actor] = actor_current.get(actor, 0) + 1
        elif baseline_start <= occurred < current_start:
            age = current_start - occurred
            bucket_index = min(BASELINE_WINDOWS - 1, int(age.total_seconds() // CURRENT_WINDOW.total_seconds()))
            buckets[bucket_index] += 1

    findings: list[BehavioralFinding] = []
    evaluated = 0
    insufficient = 0
    for actor, buckets in actor_buckets.items():
        current_count = actor_current.get(actor, 0)
        if current_count == 0:
            continue
        active_windows = sum(value > 0 for value in buckets)
        baseline_total = sum(buckets)
        if active_windows < BASELINE_REQUIRED_ACTIVE_WINDOWS or baseline_total < BASELINE_REQUIRED_EVENTS:
            insufficient += 1
            continue
        evaluated += 1
        baseline_average = baseline_total / BASELINE_WINDOWS
        threshold = max(MIN_CURRENT_EVENTS, math.ceil(baseline_average * MIN_SURGE_MULTIPLIER))
        multiplier = current_count / baseline_average if baseline_average else 0.0
        if current_count < threshold or multiplier < MIN_SURGE_MULTIPLIER:
            continue

        high = current_count >= 15 and multiplier >= 5.0
        severity = "high" if high else "medium"
        score = 80 if high else 65
        findings.append(BehavioralFinding(
            finding_key=f"ACTOR_ACTIVITY_SURGE:{actor}:{reference.strftime('%Y%m%dT%H%M')}",
            rule_id="ACTOR_ACTIVITY_SURGE",
            title="Unusual actor activity surge",
            severity=severity,
            score=score,
            actor_ref=actor,
            detected_at=reference,
            current_event_count=current_count,
            baseline_daily_average=round(baseline_average, 3),
            surge_multiplier=round(multiplier, 2),
            explanation=(
                f"This actor recorded {current_count} audit events in the latest 24 hours, "
                f"versus a six-window baseline average of {baseline_average:.2f} events per 24 hours "
                f"({multiplier:.1f}×). The baseline includes activity in {active_windows} of 6 prior windows."
            ),
            recommended_action=(
                "Review the actor's recent audit-event sequence and confirm the activity "
                "matches an approved operational task before taking any access action."
            ),
        ))

    findings.sort(key=lambda item: (item.score, item.current_event_count), reverse=True)
    return BehavioralSnapshot(
        scanned_events=len(rows),
        actors_evaluated=evaluated,
        actors_without_baseline=insufficient,
        sample_limited=False,
        findings=tuple(findings),
        generated_at=reference,
    )
