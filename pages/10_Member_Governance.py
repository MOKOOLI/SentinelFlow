from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.tenant_organization import (  # noqa: E402
    list_members, set_member_status, transfer_ownership, update_member_role,
)

st.set_page_config(page_title="Member Governance | SentinelFlow", page_icon="◈", layout="wide")
st.markdown(
    """
    <style>
    .stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 48%,#08111c 100%);}
    .panel {background:linear-gradient(145deg,#142438,#101c2b);border:1px solid #29445a;border-radius:16px;padding:20px;}
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Member governance")
st.caption("Role management, access suspension and controlled ownership transfer")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider.")
    st.stop()
try:
    claims = st.user.to_dict()
    identity = validate_identity_claims(claims)
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
tenant_id = st.session_state.get("sentinelflow_selected_tenant")
if not database_url or not tenant_id:
    st.error("Select a verified organization in the main workspace first.")
    st.stop()


def run_as_manager(operation):
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        if context.role not in {Role.OWNER, Role.ADMIN}:
            raise PermissionError("Member governance requires Owner or Admin access.")
        return operation(conn, context)


try:
    members = run_as_manager(lambda conn, _ctx: list_members(conn))
except (TenantContextError, PermissionError):
    st.error("Your current organization role does not permit member governance.")
    st.stop()
except Exception:
    st.error("Member directory is temporarily unavailable.")
    st.stop()

owners = [m for m in members if m.role == Role.OWNER and m.status == "active"]
admins = [m for m in members if m.role == Role.ADMIN and m.status == "active"]
active = sum(m.status == "active" for m in members)
suspended = len(members) - active
c1, c2, c3 = st.columns(3)
c1.metric("Total members", len(members))
c2.metric("Active access", active)
c3.metric("Suspended", suspended)

st.markdown('<div class="panel"><h3 style="color:#f3f8fc">Organization directory</h3><p style="color:#91a7bc">Sensitive identity fields are visible only to authorized organization managers.</p></div>', unsafe_allow_html=True)
frame = pd.DataFrame([
    {
        "Member": m.display_name or m.email,
        "Email": m.email,
        "Role": m.role.value.title(),
        "Status": m.status.title(),
        "User reference": m.user_id,
    }
    for m in members
])
st.dataframe(frame.drop(columns=["User reference"]), use_container_width=True, hide_index=True)

manageable = [
    m for m in members
    if m.role != Role.OWNER
    and (identity and True)
]
if not manageable:
    st.info("No non-Owner members are available to manage yet. Invite teammates first.")
else:
    by_id = {m.user_id: m for m in manageable}
    labels = {
        m.user_id: f"{m.display_name or m.email} · {m.role.value.title()} · {m.status.title()}"
        for m in manageable
    }
    st.markdown("## Manage member access")
    target_id = st.selectbox("Select member", list(by_id), format_func=lambda value: labels[value])
    target = by_id[target_id]
    actor_role = next((m.role for m in members if m.email.casefold() == identity.email.casefold()), None)
    if actor_role == Role.OWNER:
        role_options = ["admin", "auditor", "analyst"]
    else:
        role_options = ["auditor", "analyst"] if target.role in {Role.AUDITOR, Role.ANALYST} else []
    if role_options:
        current_role = target.role.value if target.role.value in role_options else role_options[0]
        with st.form("change_member_role"):
            selected_role = st.selectbox("New role", role_options, index=role_options.index(current_role))
            change = st.form_submit_button("Save role change", type="primary")
        if change:
            try:
                run_as_manager(lambda conn, _ctx: update_member_role(
                    conn, target_user_id=target_id, new_role=selected_role
                ))
                st.success("Member role updated and recorded in the security audit.")
                st.rerun()
            except Exception:
                st.error("Role change was denied or could not be saved.")
    else:
        st.info("Only the Owner can manage another Admin's role.")

    if target.status == "active":
        with st.form("suspend_member"):
            confirm_suspend = st.checkbox("I understand this immediately revokes the selected member's organization access.")
            suspend = st.form_submit_button("Suspend access", disabled=not confirm_suspend)
        if suspend:
            try:
                run_as_manager(lambda conn, _ctx: set_member_status(
                    conn, target_user_id=target_id, status="suspended"
                ))
                st.success("Member access suspended. Membership history is retained.")
                st.rerun()
            except Exception:
                st.error("Access could not be suspended.")
    else:
        if st.button("Reactivate member access", type="primary"):
            try:
                run_as_manager(lambda conn, _ctx: set_member_status(
                    conn, target_user_id=target_id, status="active"
                ))
                st.success("Member access reactivated.")
                st.rerun()
            except Exception:
                st.error("Member access could not be reactivated.")

if owners and owners[0].email.casefold() == identity.email.casefold():
    transfer_targets = [m for m in members if m.status == "active" and m.role != Role.OWNER]
    if transfer_targets:
        st.markdown("## Transfer organization ownership")
        transfer_map = {m.user_id: m for m in transfer_targets}
        with st.form("transfer_ownership"):
            new_owner_id = st.selectbox(
                "New Owner",
                list(transfer_map),
                format_func=lambda value: f"{transfer_map[value].display_name or transfer_map[value].email} · {transfer_map[value].role.value.title()}",
            )
            acknowledge = st.checkbox("I understand my role will become Admin after the transfer.")
            transfer = st.form_submit_button("Transfer ownership", disabled=not acknowledge)
        if transfer:
            try:
                run_as_manager(lambda conn, _ctx: transfer_ownership(
                    conn, target_user_id=new_owner_id
                ))
                st.success("Ownership transferred. Your role is now Admin.")
                st.rerun()
            except Exception:
                st.error("Ownership transfer was denied or could not be completed.")

st.caption("All changes are transaction-scoped and audited. Suspended memberships are retained; no member history is physically deleted.")
