"""Resolve verified identities into transaction-local tenant contexts.

This module is an authorization boundary helper, not an OIDC verifier. Its
caller must validate the provider token (signature, issuer, audience, expiry,
nonce as applicable) before passing the subject here.
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_db import set_identity_subject, set_tenant_context


@dataclass(frozen=True, slots=True)
class TenantContext:
    user_id: str
    tenant_id: str
    role: Role


class TenantContextError(PermissionError):
    """Raised when a verified identity has no unambiguous active membership."""


def _uuid(value: str) -> str:
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise TenantContextError("Invalid identity or tenant reference.") from exc


def load_tenant_context(conn, *, verified_idp_subject: str, tenant_id: str) -> TenantContext:
    """Resolve an already-verified IdP subject and establish tenant RLS context.

    Must run inside the same database transaction as subsequent tenant queries.
    The subject must come from a verified identity token, never a form field.
    """
    safe_tenant_id = _uuid(tenant_id)
    set_identity_subject(conn, idp_subject=verified_idp_subject)

    user_row = conn.execute(
        "SELECT id FROM public.sf_users "
        "WHERE idp_subject = current_setting('app.idp_subject', true)"
    ).fetchone()
    if not user_row:
        raise TenantContextError("Identity is not provisioned.")

    user_id = _uuid(str(user_row[0]))
    conn.execute(
        "SELECT set_config('app.user_id', %s, true)",
        (user_id,),
    )
    memberships = conn.execute(
        "SELECT role, status FROM public.sf_tenant_memberships "
        "WHERE tenant_id = %s AND user_id = %s",
        (safe_tenant_id, user_id),
    ).fetchall()

    if len(memberships) != 1:
        raise TenantContextError("Tenant membership is missing or ambiguous.")
    role_value, status = memberships[0]
    if status != "active":
        raise TenantContextError("Tenant membership is not active.")
    try:
        role = Role(role_value)
    except (ValueError, TypeError) as exc:
        raise TenantContextError("Tenant membership has an unknown role.") from exc

    set_tenant_context(
        conn, user_id=user_id, tenant_id=safe_tenant_id, role=role
    )
    return TenantContext(user_id=user_id, tenant_id=safe_tenant_id, role=role)
