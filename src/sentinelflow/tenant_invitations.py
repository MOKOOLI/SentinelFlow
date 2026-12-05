"""One-time tenant invitations with hashed bearer tokens.

All functions require an open database transaction whose tenant/user/role
context was established by trusted backend code. The OIDC adapter must verify
the identity token and the email_verified claim before accept_invitation.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContextError
from sentinelflow.tenant_db import set_identity_subject, set_tenant_context

_ALLOWED_ROLES = frozenset({"admin", "auditor", "analyst"})
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


@dataclass(frozen=True, slots=True)
class CreatedInvitation:
    invitation_id: str
    email: str
    role: str
    expires_at: datetime
    token: str


@dataclass(frozen=True, slots=True)
class AcceptedInvitation:
    invitation_id: str
    tenant_id: str
    user_id: str
    role: str


def _email(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("A valid email address is required.")
    normalized = value.strip().casefold()
    if len(normalized) > 254 or not _EMAIL_RE.fullmatch(normalized):
        raise ValueError("A valid email address is required.")
    return normalized


def _role(value: str) -> str:
    if value not in _ALLOWED_ROLES:
        raise ValueError("Invitations cannot grant this role.")
    return value


def create_invitation(
    conn,
    *,
    email: str,
    role: str,
    created_by: str,
    expires_in_hours: int = 72,
) -> CreatedInvitation:
    """Create an invitation under an already-authorized owner/admin context.

    The caller must establish the tenant RLS context in this same transaction.
    The returned bearer token is shown once; only its SHA-256 digest is stored.
    """
    normalized_email = _email(email)
    safe_role = _role(role)
    if isinstance(expires_in_hours, bool) or not 1 <= expires_in_hours <= 336:
        raise ValueError("Invitation expiry must be between 1 and 336 hours.")
    actor = conn.execute(
        "SELECT current_setting('app.role', true)"
    ).fetchone()
    if not actor or actor[0] not in {"owner", "admin"}:
        raise TenantContextError("Member administration is not permitted.")
    if actor[0] == "admin" and safe_role not in {"analyst", "auditor"}:
        raise TenantContextError("Admins can invite only Analysts and Auditors.")
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=expires_in_hours)

    row = conn.execute(
        """
        INSERT INTO public.sf_tenant_invitations
            (tenant_id, email, role, token_digest, expires_at, created_by)
        VALUES
            (current_setting('app.tenant_id')::uuid, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (normalized_email, safe_role, digest, expires_at, created_by),
    ).fetchone()
    if not row:
        raise TenantContextError("Invitation could not be created.")

    invitation_id = str(row[0])
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES
            (current_setting('app.tenant_id')::uuid, %s, 'member_invited',
             'invitation', %s, jsonb_build_object('role', %s))
        """,
        (created_by, invitation_id, safe_role),
    )
    return CreatedInvitation(
        invitation_id=invitation_id,
        email=normalized_email,
        role=safe_role,
        expires_at=expires_at,
        token=token,
    )


def accept_invitation(
    conn,
    *,
    verified_idp_subject: str,
    verified_email: str,
    email_verified: bool,
    token: str,
) -> AcceptedInvitation:
    """Accept an invitation for the authenticated, email-verified account.

    Must run in one transaction. The token is never logged or returned.
    The caller must commit only after this function succeeds.
    """
    if email_verified is not True:
        raise TenantContextError("A verified email address is required.")
    normalized_email = _email(verified_email)
    if not isinstance(token, str) or not 32 <= len(token) <= 256:
        raise TenantContextError("Invitation is invalid or expired.")
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()

    set_identity_subject(conn, idp_subject=verified_idp_subject)
    user = conn.execute(
        """
        SELECT id, email FROM public.sf_users
        WHERE idp_subject = current_setting('app.idp_subject', true)
        """
    ).fetchone()
    if not user:
        raise TenantContextError("Identity is not provisioned.")
    user_id, stored_email = str(user[0]), _email(user[1])
    if stored_email != normalized_email:
        raise TenantContextError("Verified email does not match the provisioned account.")

    conn.execute(
        "SELECT set_config('app.user_id', %s, true), "
        "set_config('app.verified_email', %s, true)",
        (user_id, normalized_email),
    )
    invitation = conn.execute(
        """
        SELECT id, tenant_id, role
        FROM public.sf_tenant_invitations
        WHERE token_digest = %s
          AND lower(email) = current_setting('app.verified_email', true)
          AND accepted_at IS NULL
          AND expires_at > now()
        FOR UPDATE
        """,
        (digest,),
    ).fetchone()
    if not invitation:
        raise TenantContextError("Invitation is invalid, expired, or already used.")

    invitation_id, tenant_id, role = map(str, invitation)
    _role(role)
    set_tenant_context(
        conn, user_id=user_id, tenant_id=tenant_id, role=Role.ANALYST
    )
    conn.execute(
        """
        UPDATE public.sf_tenant_invitations
        SET accepted_at = now(), accepted_by = %s
        WHERE id = %s AND accepted_at IS NULL
        """,
        (user_id, invitation_id),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_memberships
            (tenant_id, user_id, role, status)
        VALUES (%s, %s, %s, 'active')
        """,
        (tenant_id, user_id, role),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_security_events
            (tenant_id, actor_user_id, event_type, target_type, target_ref, details)
        VALUES
            (%s, %s, 'invitation_accepted', 'invitation', %s,
             jsonb_build_object('role', %s))
        """,
        (tenant_id, user_id, invitation_id, role),
    )
    return AcceptedInvitation(
        invitation_id=invitation_id,
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
    )
