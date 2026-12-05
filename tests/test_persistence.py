from types import SimpleNamespace

from sentinelflow.persistence import persist_observed_run


def sample_record():
    return SimpleNamespace(
        run_id="run-001",
        replay_of=None,
        ticket_id="CUSTOMER-IDENTIFIER",
        started_at_utc="2026-12-05T10:00:00+00:00",
        completed_at_utc="2026-12-05T10:00:01+00:00",
        duration_ms=1000.0,
        status="completed",
        stage_count=2,
        stage_trace=(
            {"agent": "Intake", "status": "completed", "summary": "contains private text"},
            {"agent": "Triage", "status": "completed", "summary": "another private summary"},
        ),
        priority="High",
        intent="service",
        policy_id="DEMO-01",
        draft_source="local",
        risk_flags=("human_review",),
        human_review_required=True,
        can_send_automatically=False,
        output_fingerprint="a" * 64,
        error_type=None,
    )


def test_persistence_is_disabled_without_database_url(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert persist_observed_run(sample_record()) == {"status": "disabled"}


def test_persistence_payload_omits_raw_ticket_identifier_and_stage_summaries(monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_WORKSPACE_ID", "demo-workspace")
    record = sample_record()
    captured = {}

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query, params=None):
            if params:
                captured.update(params)

    monkeypatch.setenv("DATABASE_URL", "postgresql://not-a-real-connection")
    monkeypatch.setattr("sentinelflow.persistence._connect", lambda url=None: FakeConnection())
    result = persist_observed_run(record)

    assert result["status"] == "persisted"
    assert captured["workspace_id"] == "demo-workspace"
    assert captured["ticket_ref"] != record.ticket_id
    assert "CUSTOMER-IDENTIFIER" not in str(captured)
    assert "private text" not in str(captured)
    assert "summary" not in captured["stage_trace"]
    assert captured["can_send_automatically"] is False


def test_database_failure_does_not_break_workflow_persistence(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://not-a-real-connection")

    def fail_connect(url=None):
        raise OSError("connection details must not leak")

    monkeypatch.setattr("sentinelflow.persistence._connect", fail_connect)
    result = persist_observed_run(sample_record())
    assert result == {"status": "error", "error_type": "OSError"}
