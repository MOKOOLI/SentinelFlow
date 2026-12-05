from datetime import datetime, timezone
from unittest.mock import Mock
from uuid import uuid4

import pytest

from sentinelflow.tenant_context import TenantContextError
from sentinelflow.risk_cases import list_risk_cases, sync_risk_findings, update_risk_case


USER, TENANT, CASE = str(uuid4()), str(uuid4()), str(uuid4())


def context(role="auditor"):
    conn = Mock()
    conn.execute.return_value.fetchone.return_value = (USER, TENANT, role)
    return conn


def test_list_requires_valid_tenant_context():
    conn = Mock()
    conn.execute.return_value.fetchone.return_value = (None, None, None)
    with pytest.raises(TenantContextError):
        list_risk_cases(conn)


def test_analyst_cannot_create_cases():
    conn = context("analyst")
    with pytest.raises(PermissionError):
        sync_risk_findings(conn, [], opened_by=USER)


def test_sync_inserts_only_new_finding_and_records_creation_history():
    conn = context()
    finding = Mock(finding_key="rule:actor:time", rule_id="RULE", title="Title",
                   severity="high", score=80, actor_ref="opaque123",
                   explanation="Reason", recommended_action="Review",
                   detected_at=datetime.now(timezone.utc))
    conn.execute.side_effect = [
        Mock(fetchone=Mock(return_value=(USER, TENANT, "auditor"))),
        Mock(fetchone=Mock(return_value=(CASE,))),
        Mock(),
    ]
    assert sync_risk_findings(conn, [finding], opened_by=USER) == 1
    assert conn.execute.call_count == 3
    assert "ON CONFLICT (tenant_id, finding_key) DO NOTHING" in conn.execute.call_args_list[1].args[0]
    assert "INSERT INTO public.sf_risk_case_history" in conn.execute.call_args_list[2].args[0]


def test_update_rejects_unknown_status():
    conn = context()
    with pytest.raises(ValueError):
        update_risk_case(conn, case_id=CASE, status="blocked")


def test_update_case_not_found_is_tenant_scoped():
    conn = context()
    conn.execute.side_effect = [
        Mock(fetchone=Mock(return_value=(USER, TENANT, "auditor"))),
        Mock(fetchone=Mock(return_value=None)),
    ]
    with pytest.raises(LookupError):
        update_risk_case(conn, case_id=CASE, status="investigating")
    assert "tenant_id = current_setting('app.tenant_id', true)::uuid" in conn.execute.call_args.args[0]


def test_assignee_must_be_active_tenant_member():
    assignee = str(uuid4())
    conn = context()
    conn.execute.side_effect = [
        Mock(fetchone=Mock(return_value=(USER, TENANT, "auditor"))),
        Mock(fetchone=Mock(return_value=None)),
    ]
    with pytest.raises(ValueError):
        update_risk_case(conn, case_id=CASE, status="open", assigned_to=assignee)
