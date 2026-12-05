from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_access import Membership, Permission, authorize  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.tenant_invitations import create_invitation  # noqa: E402

st.set_page_config(page_title="Organization Members | SentinelFlow", page_icon="◈", layout="wide")
st.markdown(
    """
    <style>
    .stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 48%,#08111c 100%);}
    .invite-panel {background:linear-gradient(145deg,#142438,#101c2b);border:1px solid #29445a;border-radius:16px;padding:22px;}
    .muted {color:#91a7bc;}
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Organization Members")
st.caption("Invite teammates with least-privilege workspace roles")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}

if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured organization identity provider to manage members.")
    st.stop()

try:
    identity = validate_identity_claims(st.user.to_dict())
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

if os.getenv("SENTINELFLOW_INVITATIONS_ENABLED", "").strip().lower() != "true":
    st.warning("Invitation management is disabled until the invitation RLS migration is validated and deployed.")
    st.info("No invitation tokens can be created from this page yet.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
tenant_id = st.session_state.get("sentinelflow_selected_tenant")
if not database_url or not tenant_id:
    st.error("A verified database connection and selected organization are required.")
    st.stop()

def authorized_connection():
    import psycopg
    conn = psycopg.connect(database_url, connect_timeout=5)
    try:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        decision = authorize(
            authenticated_user_id=context.user_id,
            active_tenant_id=context.tenant_id,
            memberships=[Membership(
                user_id=context.user_id,
                tenant_id=context.tenant_id,
                role=context.role,
                active=True,
            )],
            permission=Permission.MANAGE_MEMBERS,
            resource_tenant_id=context.tenant_id,
        )
        if not decision.allowed:
            raise PermissionError("Member management is not permitted for this role.")
        return conn
    except Exception:
        conn.rollback()
        conn.close()
        raise

st.markdown(
    '<div class="invite-panel"><div style="color:#67dcca;font-size:11px;font-weight:700;letter-spacing:.14em">ACCESS GOVERNANCE</div>'
    '<h3 style="color:#f3f8fc;margin:8px 0">Invite a teammate</h3>'
    '<p class="muted">Invitations are bound to a verified email, expire automatically, and can never grant the Owner role.</p></div>',
    unsafe_allow_html=True,
)

with st.form("create_tenant_invitation", clear_on_submit=True):
    email = st.text_input("Work email", placeholder="colleague@company.com")
    role = st.selectbox("Workspace role", ["analyst", "auditor"], help="Admin invitations are restricted to the Owner-managed provisioning flow.")
    expiry = st.select_slider("Invitation validity", options=[24, 48, 72, 168, 336], value=72, format_func=lambda value: f"{value} hours")
    submitted = st.form_submit_button("Create secure invitation", type="primary")

if submitted:
    conn = None
    try:
        conn = authorized_connection()
        with conn:
            created = create_invitation(
                conn,
                email=email,
                role=role,
                created_by=load_tenant_context(
                    conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
                ).user_id,
                expires_in_hours=expiry,
            )
        st.success(f"Invitation created for {created.email}.")
        st.warning("This token is displayed once. Copy it now and deliver it through an approved secure channel. Email delivery is not configured.")
        st.code(created.token, language=None)
        st.caption(f"Role: {created.role.title()} · Expires: {created.expires_at.isoformat()}")
    except (ValueError, PermissionError, TenantContextError):
        st.error("Invitation could not be created. Check your role, email, and organization access.")
    except Exception:
        st.error("Invitation service is unavailable. No token was issued to the browser.")
    finally:
        if conn is not None:
            conn.close()

st.caption("Security note: only a SHA-256 token digest is stored. Raw invitation tokens are not logged or persisted in session state.")
