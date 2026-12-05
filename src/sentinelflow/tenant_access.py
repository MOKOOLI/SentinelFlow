"""Tenant-scoped role-based access control policy primitives.

This module evaluates trusted identity and membership claims supplied by an
authentication adapter. It does not authenticate users or establish sessions.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    AUDITOR = "auditor"
    ANALYST = "analyst"


class Permission(StrEnum):
    VIEW_DASHBOARD = "dashboard:view"
    VIEW_TICKETS = "tickets:view"
    TRIAGE_TICKETS = "tickets:triage"
    REVIEW_DRAFTS = "drafts:review"
    VIEW_AUDIT = "audit:view"
    EXPORT_AUDIT = "audit:export"
    MANAGE_MEMBERS = "members:manage"
    MANAGE_SETTINGS = "settings:manage"
    MANAGE_BILLING = "billing:manage"


_ROLE_PERMISSIONS = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset({
        Permission.VIEW_DASHBOARD, Permission.VIEW_TICKETS,
        Permission.TRIAGE_TICKETS, Permission.REVIEW_DRAFTS,
        Permission.VIEW_AUDIT, Permission.EXPORT_AUDIT,
        Permission.MANAGE_MEMBERS, Permission.MANAGE_SETTINGS,
    }),
    Role.AUDITOR: frozenset({
        Permission.VIEW_DASHBOARD, Permission.VIEW_AUDIT,
        Permission.EXPORT_AUDIT,
    }),
    Role.ANALYST: frozenset({
        Permission.VIEW_DASHBOARD, Permission.VIEW_TICKETS,
        Permission.TRIAGE_TICKETS, Permission.VIEW_AUDIT,
    }),
}


@dataclass(frozen=True, slots=True)
class Membership:
    user_id: str
    tenant_id: str
    role: Role
    active: bool = True


@dataclass(frozen=True, slots=True)
class AccessDecision:
    allowed: bool
    reason: str


def authorize(
    *,
    authenticated_user_id: str,
    active_tenant_id: str,
    memberships: list[Membership],
    permission: Permission,
    resource_tenant_id: str | None = None,
) -> AccessDecision:
    """Deny by default and enforce membership plus resource tenant boundary."""
    if not authenticated_user_id or not active_tenant_id:
        return AccessDecision(False, "missing_authenticated_context")
    if resource_tenant_id is not None and resource_tenant_id != active_tenant_id:
        return AccessDecision(False, "cross_tenant_resource")
    matches = [
        item for item in memberships
        if item.user_id == authenticated_user_id
        and item.tenant_id == active_tenant_id
        and item.active
    ]
    if len(matches) != 1:
        return AccessDecision(False, "membership_missing_or_ambiguous")
    membership = matches[0]
    try:
        role = Role(membership.role)
    except (ValueError, TypeError):
        return AccessDecision(False, "unknown_role")
    if permission not in _ROLE_PERMISSIONS[role]:
        return AccessDecision(False, "permission_denied")
    return AccessDecision(True, "allowed")


def permissions_for_role(role: Role) -> frozenset[Permission]:
    """Return immutable permissions for a known role."""
    return _ROLE_PERMISSIONS[Role(role)]
