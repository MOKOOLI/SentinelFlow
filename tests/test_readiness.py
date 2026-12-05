from sentinelflow.readiness import build_readiness_report


def test_readiness_reports_missing_secrets_without_exposing_values():
    report = build_readiness_report({}, {"configured": False, "available": False})
    assert report["configured_count"] == 0
    assert report["ready_for_signed_webhook_smoke_test"] is False
    rendered = repr(report)
    assert "DATABASE_URL" in rendered
    assert "secret-value" not in rendered


def test_readiness_requires_database_and_all_webhook_settings():
    env = {
        "DATABASE_URL": "postgres://private-value",
        "SENTINELFLOW_WEBHOOK_SECRET": "very-private",
        "SENTINELFLOW_WEBHOOK_URL": "https://example.test/v1/webhooks/tickets",
    }
    report = build_readiness_report(env, {"configured": True, "available": False})
    assert report["ready_for_signed_webhook_smoke_test"] is False
    assert "private-value" not in repr(report)
    assert "very-private" not in repr(report)


def test_readiness_marks_smoke_test_ready_only_when_db_is_available():
    env = {
        "DATABASE_URL": "postgres://private-value",
        "SENTINELFLOW_WEBHOOK_SECRET": "very-private",
        "SENTINELFLOW_WEBHOOK_URL": "https://example.test/v1/webhooks/tickets",
        "SENTINELFLOW_WORKSPACE_ID": "portfolio-showcase",
    }
    report = build_readiness_report(env, {"configured": True, "available": True})
    assert report["ready_for_signed_webhook_smoke_test"] is True
    assert report["configured_count"] == 4


def test_empty_whitespace_environment_values_are_missing():
    report = build_readiness_report(
        {"DATABASE_URL": "  ", "SENTINELFLOW_WEBHOOK_SECRET": ""},
        {"configured": False, "available": False},
    )
    assert report["configured_count"] == 0
