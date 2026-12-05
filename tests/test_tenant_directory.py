from unittest.mock import Mock

import pytest

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_directory import list_tenant_options


USER_ID = "20000000-0000-4000-8000-000000000001"
TENANT_A = "10000000-0000-4000-8000-000000000001"
TENANT_B = "10000000-0000-4000-8000-000000000002"


class Result:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many or []

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.many


def test_lists_only_active_membership_workspaces_and_sets_rls_per_tenant():
    conn = Mock()
    conn.execute.side_effect = [
        Result(),  # verified subject GUC
        Result(one=(USER_ID,)),
        Result(),  # app.user_id GUC
        Result(many=[(TENANT_A, "owner"), (TENANT_B, "auditor")]),
        Result(),  # tenant A GUC
        Result(one=(TENANT_A, "alpha", "Alpha Support")),
        Result(),  # tenant B GUC
        Result(one=(TENANT_B, "beta", "Beta Support")),
    ]

    options = list_tenant_options(conn, verified_idp_subject="oidc|user-123")

    assert [item.display_name for item in options] == ["Alpha Support", "Beta Support"]
    assert [item.role for item in options] == [Role.OWNER, Role.AUDITOR]
    assert conn.execute.call_args_list[3].args[1] == (USER_ID,)
    assert conn.execute.call_args_list[5].args[1] == (TENANT_A,)
    assert conn.execute.call_args_list[7].args[1] == (TENANT_B,)


def test_unprovisioned_identity_fails_closed():
    conn = Mock()
    conn.execute.side_effect = [Result(), Result(one=None)]

    with pytest.raises(TenantContextError, match="not provisioned"):
        list_tenant_options(conn, verified_idp_subject="oidc|unknown")

    assert conn.execute.call_count == 2


def test_missing_organization_after_membership_fails_closed():
    conn = Mock()
    conn.execute.side_effect = [
        Result(),
        Result(one=(USER_ID,)),
        Result(),
        Result(many=[(TENANT_A, "analyst")]),
        Result(),
        Result(one=None),
    ]

    with pytest.raises(TenantContextError, match="workspace is unavailable"):
        list_tenant_options(conn, verified_idp_subject="oidc|user-123")
