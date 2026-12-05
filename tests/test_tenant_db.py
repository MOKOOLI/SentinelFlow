from unittest.mock import Mock

import pytest

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_db import set_identity_subject, set_tenant_context


def test_verified_identity_subject_is_parameterized():
    conn = Mock()
    set_identity_subject(conn, idp_subject="oidc-subject-123")
    conn.execute.assert_called_once_with(
        "SELECT set_config('app.idp_subject', %s, true)",
        ("oidc-subject-123",),
    )


def test_blank_or_oversized_identity_subject_is_rejected():
    conn = Mock()
    for value in ("", "   ", "x" * 513, None):
        with pytest.raises(ValueError):
            set_identity_subject(conn, idp_subject=value)
    conn.execute.assert_not_called()


def test_context_uses_parameterized_transaction_local_settings():
    conn = Mock()
    set_tenant_context(
        conn,
        user_id="20000000-0000-4000-8000-000000000001",
        tenant_id="10000000-0000-4000-8000-000000000001",
        role=Role.ANALYST,
    )
    conn.execute.assert_called_once_with(
        "SELECT set_config('app.user_id', %s, true), "
        "set_config('app.tenant_id', %s, true), "
        "set_config('app.role', %s, true)",
        (
            "20000000-0000-4000-8000-000000000001",
            "10000000-0000-4000-8000-000000000001",
            "analyst",
        ),
    )


@pytest.mark.parametrize("value", ["not-a-uuid", "", None])
def test_invalid_user_or_tenant_context_fails_closed(value):
    conn = Mock()
    with pytest.raises(ValueError):
        set_tenant_context(
            conn, user_id=value,
            tenant_id="10000000-0000-4000-8000-000000000001",
            role=Role.ANALYST,
        )
    conn.execute.assert_not_called()


def test_unknown_role_fails_closed():
    conn = Mock()
    with pytest.raises(ValueError):
        set_tenant_context(
            conn,
            user_id="20000000-0000-4000-8000-000000000001",
            tenant_id="10000000-0000-4000-8000-000000000001",
            role="superuser",
        )
    conn.execute.assert_not_called()
