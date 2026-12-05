"""Transaction-local PostgreSQL context for tenant-scoped queries.

The caller must supply identity and membership claims verified by a trusted
authentication adapter. Never build this context from browser-submitted role IDs.
"""
from __future__ import annotations

from uuid import UUID

from sentinelflow.tenant_access import Role


def set_identity_subject(conn, *, idp_subject: str) -> None:
    """Set a verified OIDC subject for the initial self-user lookup."""
    if not isinstance(idp_subject, str) or not idp_subject.strip() or len(idp_subject) > 512:
        raise ValueError("Invalid verified identity subject.")
    conn.execute(
        "SELECT set_config('app.idp_subject', %s, true)",
        (idp_subject.strip(),),
    )


def set_tenant_context(conn, *, user_id: str, tenant_id: str, role: Role) -> None:
    """Set trusted RLS claims for the current transaction using bound parameters."""
    try:
        safe_user_id = str(UUID(user_id))
        safe_tenant_id = str(UUID(tenant_id))
        safe_role = Role(role).value
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid trusted tenant context.") from exc

    conn.execute(
        "SELECT set_config('app.user_id', %s, true), "
        "set_config('app.tenant_id', %s, true), "
        "set_config('app.role', %s, true)",
        (safe_user_id, safe_tenant_id, safe_role),
    )
