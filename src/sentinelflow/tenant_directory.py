"""List only organizations attached to a verified user's active memberships.

This is a discovery helper. It does not keep an authorization context alive;
protected tenant queries must call load_tenant_context inside their own
transaction.
"""
from __future__ import annotations

from dataclasses import dataclass

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_db import set_identity_subject, set_tenant_context


@dataclass(frozen=True, slots=True)
class TenantOption:
    tenant_id: str
    slug: str
    display_name: str
    role: Role


def list_tenant_options(conn, *, verified_idp_subject: str) -> tuple[TenantOption, ...]:
    """Return display metadata for active memberships of a verified identity.

    Must run within a single database transaction using a non-BYPASSRLS role.
    The IdP subject must already have been validated by the OIDC adapter.
    """
    set_identity_subject(conn, idp_subject=verified_idp_subject)
    user_row = conn.execute(
        "SELECT id FROM public.sf_users "
        "WHERE idp_subject = current_setting('app.idp_subject', true)"
    ).fetchone()
    if not user_row:
        raise TenantContextError("Identity is not provisioned.")

    user_id = str(user_row[0])
    conn.execute(
        "SELECT set_config('app.user_id', %s, true)",
        (user_id,),
    )
    memberships = conn.execute(
        "SELECT tenant_id, role FROM public.sf_tenant_memberships "
        "WHERE user_id = %s AND status = 'active' ORDER BY tenant_id",
        (user_id,),
    ).fetchall()

    options: list[TenantOption] = []
    for tenant_id, role_value in memberships:
        try:
            role = Role(role_value)
        except (ValueError, TypeError) as exc:
            raise TenantContextError("Tenant membership has an unknown role.") from exc

        set_tenant_context(
            conn, user_id=user_id, tenant_id=str(tenant_id), role=role
        )
        organization = conn.execute(
            "SELECT id, slug, display_name FROM public.sf_organizations WHERE id = %s",
            (str(tenant_id),),
        ).fetchone()
        if organization is None:
            # RLS should hide this if tenant context is not valid. Fail closed.
            raise TenantContextError("Tenant workspace is unavailable.")

        org_id, slug, display_name = organization
        options.append(
            TenantOption(
                tenant_id=str(org_id),
                slug=str(slug),
                display_name=str(display_name),
                role=role,
            )
        )

    return tuple(sorted(options, key=lambda item: item.display_name.casefold()))
