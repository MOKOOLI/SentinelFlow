from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_audit import (
    EVENT_TYPES, export_audit_rows, get_audit_summary, list_audit_events,
)


class Result:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many or []
    def fetchone(self):
        return self.one
    def fetchall(self):
        return self.many


def test_audit_summary_requires_verified_tenant_role_and_counts_scoped_rows():
    conn = Mock()
    conn.execute.side_effect = [
        Result(one=("auditor", "tenant-uuid")),
        Result(one=(12, 3, 8, 1)),
    ]
    summary = get_audit_summary(conn)
    assert (summary.total, summary.last_24_hours, summary.last_7_days) == (12, 3, 8)
    assert summary.access_denied_7_days == 1
    assert "current_setting('app.tenant_id', true)::uuid" in conn.execute.call_args_list[1].args[0]


def test_audit_reader_denies_missing_or_unknown_context():
    for role, tenant in [(None, None), ("superuser", "tenant-uuid")]:
        conn = Mock()
        conn.execute.return_value = Result(one=(role, tenant))
        with pytest.raises(TenantContextError):
            list_audit_events(conn)
        assert conn.execute.call_count == 1


@pytest.mark.parametrize("kwargs", [
    {"event_type": "arbitrary_sql"},
    {"days": 0},
    {"days": 366},
    {"limit": 0},
    {"limit": 201},
    {"offset": -1},
])
def test_audit_filters_are_bounded(kwargs):
    conn = Mock()
    conn.execute.return_value = Result(one=("owner", "tenant-uuid"))
    with pytest.raises(ValueError):
        list_audit_events(conn, **kwargs)
    assert conn.execute.call_count == 1


def test_audit_events_are_tenant_scoped_and_details_are_allowlisted():
    conn = Mock()
    now = datetime.now(timezone.utc)
    conn.execute.side_effect = [
        Result(one=("owner", "tenant-uuid")),
        Result(many=[(
            now, "member_role_changed", "user-secret-id", "user", "target-secret-id",
            {"from_role": "analyst", "to_role": "admin", "previous_owner_user_id": "private", "token": "secret"},
        )]),
    ]
    events = list_audit_events(conn, event_type="member_role_changed", days=7)
    assert len(events) == 1
    assert events[0].details == {"from_role": "analyst", "to_role": "admin"}
    assert events[0].actor_ref != "user-secret-id"
    sql, params = conn.execute.call_args_list[1].args
    assert "current_setting('app.tenant_id', true)::uuid" in sql
    assert params == (7, "member_role_changed", "member_role_changed", 100, 0)


def test_export_never_contains_raw_user_or_target_identifiers():
    now = datetime.now(timezone.utc)
    from sentinelflow.tenant_audit import AuditEvent
    events = (AuditEvent(now, "organization_created", "opaque-actor", "organization",
                         "opaque-target", {"slug": "acme"}),)
    rows = export_audit_rows(events)
    assert rows[0]["actor_reference"] == "opaque-actor"
    assert rows[0]["safe_details"] == '{"slug": "acme"}'
    assert len(EVENT_TYPES) == 9
