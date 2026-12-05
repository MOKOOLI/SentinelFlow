"""Transaction-local PostgreSQL context for tenant-scoped queries.

The caller must supply identity and membership claims verified by a trusted
authentication adapter. Never build this context from browser-submitted role IDs.
"""
from __future__ import annotations

from uuid import UUID

from sentinelflow.tenant_access import Role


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
