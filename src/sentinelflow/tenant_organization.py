"""Verified-user provisioning and organization membership administration.

Every operation runs inside one database transaction. Callers must establish
OIDC identity and tenant context from validated provider claims first.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from uuid import UUID, uuid4

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_db import set_identity_subject, set_tenant_context

_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
_MANAGED_ROLES = frozenset({"admin", "auditor", "analyst"})


@dataclass(frozen=True, slots=True)
class OrganizationCreated:
    tenant_id: str
    slug: str
    display_name: str
    owner_user_id: str


@dataclass(frozen=True, slots=True)
class OrganizationMember:
    user_id: str
    email: str
    display_name: str | None
    role: Role
    status: str
    created_at: object


def _safe_email(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("A verified email address is required.")
    email = value.strip().casefold()
    if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        raise ValueError("A verified email address is required.")
    return email


def provision_verified_user(
    conn, *, verified_idp_subject: str, verified_email: str,
    email_verified: bool, display_name: str | None = None,
) -> str:
    """Create/update only the user represented by a verified OIDC identity."""
    if email_verified is not True:
        raise TenantContextError("A verified email address is required.")
    email = _safe_email(verified_email)
    if not isinstance(display_name, (str, type(None))) or (
        isinstance(display_name, str) and len(display_name) > 200
    ):
        display_name = None
    set_identity_subject(conn, idp_subject=verified_idp_subject)
    row = conn.execute(
        """
        SELECT id, email, display_name FROM public.sf_users
        WHERE idp_subject = current_setting('app.idp_subject', true)
        """
    ).fetchone()
    if row:
        user_id = str(UUID(str(row[0])))
        conn.execute(
            "SELECT set_config('app.user_id', %s, true)", (user_id,)
        )
        conn.execute(
            """
            UPDATE public.sf_users
            SET email = %s, display_name = COALESCE(%s, display_name)
            WHERE id = %s
            """,
            (email, display_name, user_id),
        )
        return user_id

    user_id = str(uuid4())
    conn.execute(
        "SELECT set_config('app.user_id', %s, true)", (user_id,)
    )
    conn.execute(
        """
        INSERT INTO public.sf_users (id, idp_subject, email, display_name)
        VALUES (%s, current_setting('app.idp_subject', true), %s, %s)
        """,
        (user_id, email, display_name),
    )
    return user_id


def create_organization(
    conn, *, owner_user_id: str, slug: str, display_name: str,
) -> OrganizationCreated:
    """Create a workspace and its first active Owner in the current transaction."""
    safe_owner = str(UUID(owner_user_id))
    safe_slug = slug.strip().casefold() if isinstance(slug, str) else ""
    safe_name = display_name.strip() if isinstance(display_name, str) else ""
    if not _SLUG_RE.fullmatch(safe_slug):
        raise ValueError("Use a 3–64 character lowercase organization slug.")
    if not 2 <= len(safe_name) <= 160:
        raise ValueError("Organization name must contain 2–160 characters.")
    current_user = conn.execute(
        "SELECT current_setting('app.user_id', true)"
    ).fetchone()
    if not current_user or str(current_user[0]) != safe_owner:
        raise TenantContextError("Only the verified current user can own a new organization.")
    tenant_id = str(uuid4())
    set_tenant_context(
        conn, user_id=safe_owner, tenant_id=tenant_id, role=Role.OWNER
    )
    conn.execute(
        """
        INSERT INTO public.sf_organizations (id, slug, display_name)
        VALUES (%s, %s, %s)
        """,
        (tenant_id, safe_slug, safe_name),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_memberships
            (tenant_id, user_id, role, status)
        VALUES (%s, %s, 'owner', 'active')
        """,
        (tenant_id, safe_owner),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES (%s, %s, 'organization_created', 'organization', %s,
                jsonb_build_object('slug', %s))
        """,
        (tenant_id, safe_owner, tenant_id, safe_slug),
    )
    return OrganizationCreated(tenant_id, safe_slug, safe_name, safe_owner)


def list_members(conn) -> tuple[OrganizationMember, ...]:
    """List members in the already-authorized current tenant."""
    _actor_role(conn)
    rows = conn.execute(
        """
        SELECT u.id, u.email, u.display_name, m.role, m.status, m.created_at
        FROM public.sf_tenant_memberships AS m
        JOIN public.sf_users AS u ON u.id = m.user_id
        WHERE m.tenant_id = current_setting('app.tenant_id', true)::uuid
        ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1
                             WHEN 'auditor' THEN 2 ELSE 3 END, lower(u.email)
        """
    ).fetchall()
    result = []
    for user_id, email, name, role, status, created_at in rows:
        try:
            safe_role = Role(role)
        except (ValueError, TypeError) as exc:
            raise TenantContextError("A member has an unknown role.") from exc
        result.append(OrganizationMember(
            str(user_id), str(email), name, safe_role, str(status), created_at
        ))
    return tuple(result)


def _lock_organization(conn) -> None:
    row = conn.execute(
        """
        SELECT id FROM public.sf_organizations
        WHERE id = current_setting('app.tenant_id', true)::uuid
        FOR UPDATE
        """
    ).fetchone()
    if not row:
        raise TenantContextError("Organization context is unavailable.")


def _actor_role(conn) -> str:
    row = conn.execute(
        "SELECT current_setting('app.role', true), current_setting('app.user_id', true)"
    ).fetchone()
    if not row or row[0] not in {"owner", "admin"} or not row[1]:
        raise TenantContextError("Member administration is not permitted.")
    return str(row[0])


def update_member_role(conn, *, target_user_id: str, new_role: str) -> None:
    safe_target = str(UUID(target_user_id))
    if new_role not in _MANAGED_ROLES:
        raise ValueError("The Owner role can only be assigned by ownership transfer.")
    _lock_organization(conn)
    actor_role = _actor_role(conn)
    if actor_role == "admin" and new_role not in {"auditor", "analyst"}:
        raise TenantContextError("Admins cannot assign or manage Admin roles.")
    target = conn.execute(
        """
        SELECT role, status FROM public.sf_tenant_memberships
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s FOR UPDATE
        """,
        (safe_target,),
    ).fetchone()
    if not target or target[1] != "active":
        raise TenantContextError("Active member not found.")
    if target[0] == "owner":
        raise TenantContextError("Use the ownership transfer workflow for the Owner.")
    if actor_role == "admin" and target[0] not in {"auditor", "analyst"}:
        raise TenantContextError("Admins cannot modify another Admin.")
    if target[0] == new_role:
        return
    conn.execute(
        """
        UPDATE public.sf_tenant_memberships SET role = %s, updated_at = now()
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s
        """,
        (new_role, safe_target),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES (current_setting('app.tenant_id', true)::uuid,
                current_setting('app.user_id', true)::uuid,
                'member_role_changed', 'user', %s,
                jsonb_build_object('from_role', %s, 'to_role', %s))
        """,
        (safe_target, str(target[0]), new_role),
    )


def set_member_status(conn, *, target_user_id: str, status: str) -> None:
    safe_target = str(UUID(target_user_id))
    if status not in {"active", "suspended"}:
        raise ValueError("Membership status must be active or suspended.")
    _lock_organization(conn)
    actor_role = _actor_role(conn)
    actor = conn.execute(
        "SELECT current_setting('app.user_id', true)"
    ).fetchone()[0]
    if str(actor) == safe_target and status == "suspended":
        raise TenantContextError("Transfer ownership or another administrator before suspending yourself.")
    target = conn.execute(
        """
        SELECT role, status FROM public.sf_tenant_memberships
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s FOR UPDATE
        """,
        (safe_target,),
    ).fetchone()
    if not target:
        raise TenantContextError("Member not found.")
    if target[0] == "owner":
        raise TenantContextError("Transfer ownership before changing the Owner's access.")
    if actor_role == "admin" and target[0] not in {"auditor", "analyst"}:
        raise TenantContextError("Admins cannot change another Admin's access.")
    if target[1] == status:
        return
    conn.execute(
        """
        UPDATE public.sf_tenant_memberships SET status = %s, updated_at = now()
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s
        """,
        (status, safe_target),
    )
    event = "member_reactivated" if status == "active" else "member_suspended"
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES (current_setting('app.tenant_id', true)::uuid,
                current_setting('app.user_id', true)::uuid,
                %s, 'user', %s, jsonb_build_object('role', %s))
        """,
        (event, safe_target, str(target[0])),
    )


def transfer_ownership(conn, *, target_user_id: str) -> None:
    safe_target = str(UUID(target_user_id))
    _lock_organization(conn)
    if _actor_role(conn) != "owner":
        raise TenantContextError("Only the current Owner can transfer ownership.")
    actor = str(conn.execute(
        "SELECT current_setting('app.user_id', true)"
    ).fetchone()[0])
    if safe_target == actor:
        raise ValueError("Choose another active member.")
    target = conn.execute(
        """
        SELECT role, status FROM public.sf_tenant_memberships
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s FOR UPDATE
        """,
        (safe_target,),
    ).fetchone()
    if not target or target[1] != "active":
        raise TenantContextError("Choose an active organization member.")
    if target[0] == "owner":
        raise TenantContextError("The selected member is already an Owner.")
    # Demote first to satisfy the partial unique index on active owners.
    conn.execute(
        """
        UPDATE public.sf_tenant_memberships SET role = 'admin', updated_at = now()
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s
        """,
        (actor,),
    )
    conn.execute(
        """
        UPDATE public.sf_tenant_memberships SET role = 'owner', updated_at = now()
        WHERE tenant_id = current_setting('app.tenant_id', true)::uuid
          AND user_id = %s
        """,
        (safe_target,),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES (current_setting('app.tenant_id', true)::uuid,
                %s, 'owner_transferred', 'user', %s,
                jsonb_build_object('previous_owner_user_id', %s))
        """,
        (actor, safe_target, actor),
    )
    active_tenant = conn.execute(
        "SELECT current_setting('app.tenant_id', true)"
    ).fetchone()[0]
    # The former Owner must not retain Owner privileges in this transaction.
    set_tenant_context(
        conn, user_id=actor, tenant_id=str(active_tenant), role=Role.ADMIN
    )
