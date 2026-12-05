from unittest.mock import Mock
from uuid import UUID

import pytest

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import (
    TenantContextError,
    load_tenant_context,
)


USER_ID = "20000000-0000-4000-8000-000000000001"
TENANT_ID = "10000000-0000-4000-8000-000000000001"


class Result:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many or []

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


def make_connection(user_row=(USER_ID,), memberships=(("analyst", "active"),)):
    conn = Mock()
    conn.execute.side_effect = [
        Result(),  # verified subject GUC
        Result(one=user_row),
        Result(),  # app.user_id GUC
        Result(many=list(memberships)),
        Result(),  # tenant GUCs
    ]
    return conn


def test_loads_verified_subject_and_sets_active_tenant_context():
    conn = make_connection()
    context = load_tenant_context(
        conn, verified_idp_subject="oidc|user-123", tenant_id=TENANT_ID
    )
    assert context.user_id == USER_ID
    assert context.tenant_id == TENANT_ID
    assert context.role is Role.ANALYST
    assert conn.execute.call_count == 5
    assert conn.execute.call_args_list[2].args[1] == (USER_ID,)
    assert conn.execute.call_args_list[3].args[1] == (TENANT_ID, USER_ID)


def test_unknown_identity_fails_closed_before_membership_lookup():
    conn = Mock()
    conn.execute.side_effect = [Result(), Result(one=None)]
    with pytest.raises(TenantContextError, match="not provisioned"):
        load_tenant_context(conn, verified_idp_subject="oidc|missing", tenant_id=TENANT_ID)
    assert conn.execute.call_count == 2


@pytest.mark.parametrize("memberships", [[], [("owner", "active"), ("analyst", "active")]])
def test_missing_or_ambiguous_membership_fails_closed(memberships):
    conn = make_connection(memberships=memberships)
    with pytest.raises(TenantContextError, match="missing or ambiguous"):
        load_tenant_context(conn, verified_idp_subject="oidc|user-123", tenant_id=TENANT_ID)
    assert conn.execute.call_count == 4


def test_suspended_membership_fails_closed():
    conn = make_connection(memberships=[("analyst", "suspended")])
    with pytest.raises(TenantContextError, match="not active"):
        load_tenant_context(conn, verified_idp_subject="oidc|user-123", tenant_id=TENANT_ID)
    assert conn.execute.call_count == 4


def test_unknown_role_fails_closed():
    conn = make_connection(memberships=[("root", "active")])
    with pytest.raises(TenantContextError, match="unknown role"):
        load_tenant_context(conn, verified_idp_subject="oidc|user-123", tenant_id=TENANT_ID)
    assert conn.execute.call_count == 4


def test_invalid_tenant_id_fails_before_database_access():
    conn = Mock()
    with pytest.raises(TenantContextError, match="Invalid identity"):
        load_tenant_context(conn, verified_idp_subject="oidc|user-123", tenant_id="not-a-uuid")
    conn.execute.assert_not_called()
