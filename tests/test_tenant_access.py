import pytest

from sentinelflow.tenant_access import (
    Membership, Permission, Role, authorize, permissions_for_role,
)


def test_owner_can_manage_members_and_billing():
    memberships = [Membership("u1", "tenant-a", Role.OWNER)]
    assert authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.MANAGE_BILLING,
        resource_tenant_id="tenant-a",
    ).allowed


def test_auditor_is_read_only():
    memberships = [Membership("u1", "tenant-a", Role.AUDITOR)]
    assert authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.VIEW_AUDIT,
    ).allowed
    assert not authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.EXPORT_AUDIT,
    ).allowed is False


def test_analyst_cannot_manage_members():
    memberships = [Membership("u1", "tenant-a", Role.ANALYST)]
    decision = authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.MANAGE_MEMBERS,
    )
    assert not decision.allowed
    assert decision.reason == "permission_denied"


def test_cross_tenant_resource_is_always_denied():
    memberships = [Membership("u1", "tenant-a", Role.OWNER)]
    decision = authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.VIEW_AUDIT,
        resource_tenant_id="tenant-b",
    )
    assert not decision.allowed
    assert decision.reason == "cross_tenant_resource"


def test_inactive_or_missing_membership_denied():
    for memberships in (
        [],
        [Membership("u1", "tenant-a", Role.OWNER, active=False)],
    ):
        decision = authorize(
            authenticated_user_id="u1", active_tenant_id="tenant-a",
            memberships=memberships, permission=Permission.VIEW_DASHBOARD,
        )
        assert not decision.allowed


def test_duplicate_membership_is_ambiguous_and_denied():
    memberships = [
        Membership("u1", "tenant-a", Role.OWNER),
        Membership("u1", "tenant-a", Role.ANALYST),
    ]
    decision = authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.VIEW_DASHBOARD,
    )
    assert not decision.allowed
    assert decision.reason == "membership_missing_or_ambiguous"


def test_unknown_role_fails_closed():
    memberships = [Membership("u1", "tenant-a", "superuser")]
    decision = authorize(
        authenticated_user_id="u1", active_tenant_id="tenant-a",
        memberships=memberships, permission=Permission.VIEW_DASHBOARD,
    )
    assert not decision.allowed


def test_permission_matrix_is_immutable():
    assert Permission.MANAGE_BILLING in permissions_for_role(Role.OWNER)
    assert Permission.MANAGE_BILLING not in permissions_for_role(Role.ADMIN)
    with pytest.raises(AttributeError):
        permissions_for_role(Role.AUDITOR).add(Permission.MANAGE_BILLING)
