from datetime import datetime, timezone

from sentinelflow.engine import Ticket
from sentinelflow.observability import (
    make_replay_snapshot,
    observed_run_as_dict,
    run_observed_workflow,
    ticket_from_snapshot,
)


def sample_ticket():
    return Ticket(
        ticket_id="OBS-001",
        customer="Synthetic Customer",
        channel="Email",
        subject="Brake failure",
        message="Smoke from brakes; vehicle feels unsafe.",
        status="Open",
    )


def test_observed_run_captures_metadata_without_raw_message():
    ticket = sample_ticket()
    record, result = run_observed_workflow(ticket)
    payload = observed_run_as_dict(record)
    assert result is not None
    assert record.status == "completed"
    assert record.stage_count == 5
    assert record.duration_ms >= 0
    assert record.output_fingerprint and len(record.output_fingerprint) == 64
    assert "message" not in payload
    assert record.can_send_automatically is False
    assert record.human_review_required is True


def test_replay_snapshot_round_trip_preserves_ticket_fields():
    original = sample_ticket()
    replayed = ticket_from_snapshot(make_replay_snapshot(original))
    assert replayed == original


def test_replay_records_parent_run_reference():
    first, _ = run_observed_workflow(sample_ticket())
    second, result = run_observed_workflow(sample_ticket(), replay_of=first.run_id)
    assert result is not None
    assert second.replay_of == first.run_id
    assert second.run_id != first.run_id


def test_failed_workflow_is_recorded_without_exposing_exception_text():
    def failing_runner(*args, **kwargs):
        raise RuntimeError("customer message should never enter the run record")

    record, result = run_observed_workflow(sample_ticket(), runner=failing_runner)
    assert result is None
    assert record.status == "failed"
    assert record.error_type == "RuntimeError"
    assert "customer message" not in str(observed_run_as_dict(record))


def test_clock_and_timer_can_be_injected_for_reproducible_duration():
    moments = iter([
        datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 5, 12, 0, 1, tzinfo=timezone.utc),
    ])
    ticks = iter([10.0, 10.125])
    record, result = run_observed_workflow(
        sample_ticket(), clock=lambda: next(moments), timer=lambda: next(ticks)
    )
    assert result is not None
    assert record.duration_ms == 125.0
