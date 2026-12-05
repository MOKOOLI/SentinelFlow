"""Focused tests for webhook receipt state handling."""
import sys
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import connector_api
from sentinelflow.connectors import payload_digest


def test_mark_event_hides_database_exception_details(monkeypatch):
    secret_text = "postgres://private-password@db.example/app"

    def broken_connect(*args, **kwargs):
        raise RuntimeError(secret_text)

    monkeypatch.setenv("DATABASE_URL", "postgres://configured")
    monkeypatch.setattr(connector_api.psycopg, "connect", broken_connect)

    with pytest.raises(HTTPException) as exc:
        connector_api._mark_event("crm:event-1", "completed")

    assert exc.value.status_code == 503
    assert secret_text not in exc.value.detail
    assert "Could not update" in exc.value.detail


def test_mark_event_requires_database_configuration(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(HTTPException) as exc:
        connector_api._mark_event("crm:event-1", "completed")

    assert exc.value.status_code == 503


def test_claim_event_reports_processing_receipt_without_replaying(monkeypatch):
    raw_body = b'{"ticket_id":"SYN-1"}'
    digest = payload_digest(raw_body)

    class Cursor:
        def __init__(self, row):
            self.row = row

        def fetchone(self):
            return self.row

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query, params=None):
            if "INSERT INTO connector_event_receipts" in query:
                return Cursor(None)
            if "SELECT payload_sha256, status" in query:
                return Cursor((digest, "processing"))
            return Cursor(None)

    monkeypatch.setenv("DATABASE_URL", "postgres://configured")
    monkeypatch.setattr(connector_api.psycopg, "connect", lambda *a, **k: Connection())

    assert connector_api._claim_event("crm:event-1", raw_body) == "processing"


def test_mark_event_rejects_unknown_state_before_database_access(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://configured")

    with pytest.raises(ValueError, match="Invalid connector receipt status"):
        connector_api._mark_event("crm:event-1", "pending")
