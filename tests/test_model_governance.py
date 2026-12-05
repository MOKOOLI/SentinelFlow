from dataclasses import fields
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from sentinelflow.model_governance import (
    record_governance_run,
    set_review_status,
    summarize_governance_runs,
)


def make_result():
    return SimpleNamespace(
        provider_model="gpt-test",
        latency_ms=245.5,
        input_tokens=300,
        output_tokens=120,
        findings=(
            {"claim": "Claim A", "evidence_refs": ("E01",)},
            {"claim": "Claim B", "evidence_refs": ("E02", "E03")},
        ),
        summary="Private generated summary",
    )


def test_record_contains_only_sanitized_operational_metadata():
    record = record_governance_run(
        make_result(), evidence_count=4,
        now=datetime(2026, 12, 5, tzinfo=timezone.utc),
    )
    names = {field.name for field in fields(record)}
    assert "summary" not in names
    assert "claim" not in names
    assert "case_id" not in names
    assert record.finding_count == 2
    assert record.cited_finding_count == 2
    assert record.cited_evidence_count == 3
    assert record.review_status == "pending"


def test_aggregate_metrics_report_review_and_grounding_signals():
    one = record_governance_run(make_result(), evidence_count=4)
    two = record_governance_run(make_result(), evidence_count=3)
    reviewed = set_review_status((one, two), one.run_id, "verified")
    summary = summarize_governance_runs(reviewed)
    assert summary["total_runs"] == 2
    assert summary["pending_reviews"] == 1
    assert summary["verified_runs"] == 1
    assert summary["finding_citation_rate"] == 1.0
    assert summary["evidence_coverage_rate"] == 1.0
    assert summary["human_review_rate"] == 0.5
    assert summary["total_tokens"] == 840


def test_review_decision_is_allowlisted_and_requires_existing_run():
    run = record_governance_run(make_result(), evidence_count=3)
    with pytest.raises(ValueError, match="Unsupported"):
        set_review_status((run,), run.run_id, "auto_approve")
    with pytest.raises(ValueError, match="not found"):
        set_review_status((run,), "missing", "verified")


def test_negative_token_usage_is_rejected():
    result = make_result()
    result.input_tokens = -1
    with pytest.raises(ValueError, match="non-negative"):
        record_governance_run(result, evidence_count=2)


def test_empty_summary_has_no_fake_metrics():
    summary = summarize_governance_runs([])
    assert summary["total_runs"] == 0
    assert summary["average_latency_ms"] is None
    assert summary["total_tokens"] is None
    assert summary["finding_citation_rate"] is None
