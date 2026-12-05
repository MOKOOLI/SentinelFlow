from unittest.mock import Mock
from uuid import UUID

import pytest

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_organization import (
    create_organization, list_members, provision_verified_user,
    set_member_status, transfer_ownership, update_member_role,
)

USER = "20000000-0000-4000-8000-000000000001"
OTHER = "20000000-0000-4000-8000-000000000002"
TENANT = "10000000-0000-4000-8000-000000000001"


class Result:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many or []
    def fetchone(self):
        return self.one
    def fetchall(self):
        return self.many


def test_provision_verified_user_requires_verified_email_before_queries():
    conn = Mock()
    with pytest.raises(TenantContextError, match="verified email"):
        provision_verified_user(
            conn, verified_idp_subject="oidc|user", verified_email="a@example.com",
            email_verified=False,
        )
    conn.execute.assert_not_called()


def test_provision_verified_user_inserts_only_self_with_generated_id():
    conn = Mock()
    conn.execute.side_effect = [Result(), Result(one=None), Result(), Result()]
    user_id = provision_verified_user(
        conn, verified_idp_subject="oidc|user", verified_email="A@Example.com",
        email_verified=True, display_name="Analyst",
    )
    UUID(user_id)
    insert_sql = conn.execute.call_args_list[3].args[0]
    assert "current_setting('app.idp_subject', true)" in insert_sql
    assert conn.execute.call_args_list[3].args[1][1:] == ("a@example.com", "Analyst")


def test_create_organization_creates_owner_and_audit_event():
    conn = Mock()
    conn.execute.side_effect = [Result(one=(USER,)), Result(), Result(), Result(), Result()]
    created = create_organization(
        conn, owner_user_id=USER, slug="Acme-Helpdesk", display_name="Acme Support"
    )
    assert created.slug == "acme-helpdesk"
    assert created.owner_user_id == USER
    UUID(created.tenant_id)
    assert conn.execute.call_args_list[3].args[1] == (created.tenant_id, USER)
    assert "organization_created" in conn.execute.call_args_list[4].args[0]


@pytest.mark.parametrize("slug,name", [
    ("x", "Acme"), ("bad slug", "Acme"), ("valid-slug", "x")
])
def test_create_organization_rejects_invalid_fields(slug, name):
    conn = Mock()
    with pytest.raises(ValueError):
        create_organization(conn, owner_user_id=USER, slug=slug, display_name=name)
    conn.execute.assert_not_called()


def test_update_member_role_blocks_owner_assignment_and_admin_escalation():
    conn = Mock()
    with pytest.raises(ValueError, match="ownership transfer"):
        update_member_role(conn, target_user_id=OTHER, new_role="owner")
    conn.execute.assert_not_called()


def test_update_member_role_rejects_admin_actor_granting_admin():
    conn = Mock()
    conn.execute.side_effect = [
        Result(one=(TENANT,)), Result(one=("admin", USER)),
    ]
    with pytest.raises(TenantContextError, match="cannot assign"):
        update_member_role(conn, target_user_id=OTHER, new_role="admin")
    assert conn.execute.call_count == 2


def test_set_member_status_blocks_self_suspension():
    conn = Mock()
    conn.execute.side_effect = [
        Result(one=(TENANT,)), Result(one=("owner", USER)), Result(one=(USER,)),
    ]
    with pytest.raises(TenantContextError, match="yourself"):
        set_member_status(conn, target_user_id=USER, status="suspended")
    assert conn.execute.call_count == 3


def test_transfer_ownership_demotes_current_owner_before_promoting_target():
    conn = Mock()
    conn.execute.side_effect = [
        Result(one=(TENANT,)), Result(one=("owner", USER)),
        Result(one=(USER,)), Result(one=("analyst", "active")),
        Result(), Result(), Result(), Result(one=(TENANT,)), Result(),
    ]
    transfer_ownership(conn, target_user_id=OTHER)
    first_update = conn.execute.call_args_list[4].args[0]
    second_update = conn.execute.call_args_list[5].args[0]
    assert "role = 'admin'" in first_update
    assert "role = 'owner'" in second_update
    assert "set_config('app.role'" in conn.execute.call_args_list[8].args[0]


def test_list_members_maps_roles_and_statuses():
    conn = Mock()
    conn.execute.side_effect = [
        Result(one=("owner", USER)),
        Result(many=[
            (USER, "a@example.com", "A", "owner", "active", None),
            (OTHER, "b@example.com", "B", "analyst", "suspended", None),
        ]),
    ]
    members = list_members(conn)
    assert len(members) == 2
    assert members[0].role == Role.OWNER
    assert members[1].status == "suspended"
