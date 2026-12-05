from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_invitations import accept_invitation, create_invitation


TENANT_ID = "10000000-0000-4000-8000-000000000001"
USER_ID = "20000000-0000-4000-8000-000000000001"
INVITATION_ID = "30000000-0000-4000-8000-000000000001"


class Result:
    def __init__(self, one=None):
        self.one = one

    def fetchone(self):
        return self.one


def test_create_invitation_stores_digest_not_raw_token_and_audits():
    conn = Mock()
    conn.execute.side_effect = [Result(one=("owner",)), Result(one=(INVITATION_ID,)), Result()]
    invitation = create_invitation(
        conn,
        email="  Analyst@Example.com ",
        role="analyst",
        created_by=USER_ID,
        expires_in_hours=48,
    )
    insert_sql = conn.execute.call_args_list[1].args[0]
    params = conn.execute.call_args_list[1].args[1]
    assert invitation.email == "analyst@example.com"
    assert invitation.role == "analyst"
    assert invitation.token not in params
    assert len(params[2]) == 64
    assert params[2] != invitation.token
    assert "token_digest" in insert_sql
    assert conn.execute.call_count == 3


@pytest.mark.parametrize("role", ["owner", "superuser", ""])
def test_create_invitation_rejects_privileged_or_unknown_roles(role):
    conn = Mock()
    with pytest.raises(ValueError):
        create_invitation(conn, email="a@example.com", role=role, created_by=USER_ID)
    conn.execute.assert_not_called()


def test_create_invitation_rejects_invalid_expiry_and_email():
    conn = Mock()
    for hours in (0, 337, True):
        with pytest.raises(ValueError):
            create_invitation(
                conn, email="a@example.com", role="analyst",
                created_by=USER_ID, expires_in_hours=hours
            )
    with pytest.raises(ValueError):
        create_invitation(conn, email="not-an-email", role="analyst", created_by=USER_ID)
    conn.execute.assert_not_called()



def test_admin_cannot_create_admin_invitation():
    conn = Mock()
    conn.execute.return_value = Result(one=("admin",))
    with pytest.raises(TenantContextError, match="only Analysts and Auditors"):
        create_invitation(
            conn, email="new-admin@example.com", role="admin",
            created_by=USER_ID,
        )
    assert conn.execute.call_count == 1


def test_accept_invitation_activates_membership_and_audits_without_returning_token():
    conn = Mock()
    conn.execute.side_effect = [
        Result(),  # verified subject GUC
        Result(one=(USER_ID, "analyst@example.com")),
        Result(),  # user/email GUC
        Result(one=(INVITATION_ID, TENANT_ID, "analyst")),
        Result(),  # establish tenant RLS context
        Result(),  # mark invitation accepted
        Result(),  # insert membership
        Result(),  # security event
    ]
    accepted = accept_invitation(
        conn,
        verified_idp_subject="oidc|user-1",
        verified_email="Analyst@example.com",
        email_verified=True,
        token="x" * 48,
    )
    assert accepted.tenant_id == TENANT_ID
    assert accepted.user_id == USER_ID
    assert accepted.role == "analyst"
    assert conn.execute.call_args_list[5].args[1] == (USER_ID, INVITATION_ID)
    assert conn.execute.call_args_list[6].args[1] == (TENANT_ID, USER_ID, "analyst")


def test_accept_requires_verified_email_before_database_access():
    conn = Mock()
    with pytest.raises(TenantContextError, match="verified email"):
        accept_invitation(
            conn, verified_idp_subject="oidc|user-1",
            verified_email="analyst@example.com", email_verified=False,
            token="x" * 48,
        )
    conn.execute.assert_not_called()


def test_accept_rejects_unprovisioned_user():
    conn = Mock()
    conn.execute.side_effect = [Result(), Result(one=None)]
    with pytest.raises(TenantContextError, match="not provisioned"):
        accept_invitation(
            conn, verified_idp_subject="oidc|missing",
            verified_email="analyst@example.com", email_verified=True,
            token="x" * 48,
        )
    assert conn.execute.call_count == 2


def test_accept_rejects_email_mismatch():
    conn = Mock()
    conn.execute.side_effect = [
        Result(),
        Result(one=(USER_ID, "other@example.com")),
    ]
    with pytest.raises(TenantContextError, match="does not match"):
        accept_invitation(
            conn, verified_idp_subject="oidc|user-1",
            verified_email="analyst@example.com", email_verified=True,
            token="x" * 48,
        )
    assert conn.execute.call_count == 2


def test_accept_rejects_invalid_token_without_database_access():
    conn = Mock()
    with pytest.raises(TenantContextError, match="invalid or expired"):
        accept_invitation(
            conn, verified_idp_subject="oidc|user-1",
            verified_email="analyst@example.com", email_verified=True,
            token="short",
        )
    conn.execute.assert_not_called()
