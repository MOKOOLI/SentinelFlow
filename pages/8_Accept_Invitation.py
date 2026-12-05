from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_context import TenantContextError  # noqa: E402
from sentinelflow.tenant_invitations import accept_invitation  # noqa: E402

st.set_page_config(page_title="Accept Invitation | SentinelFlow", page_icon="◈", layout="centered")
st.markdown(
    """
    <style>
    .stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 48%,#08111c 100%);}
    .invite-panel {background:linear-gradient(145deg,#142438,#101c2b);border:1px solid #29445a;border-radius:16px;padding:22px;}
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Accept organization invitation")
st.caption("Join a SentinelFlow workspace securely")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}

if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in with the email address that received the invitation.")
    st.stop()

try:
    claims = st.user.to_dict()
    identity = validate_identity_claims(claims)
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

if os.getenv("SENTINELFLOW_INVITATIONS_ENABLED", "").strip().lower() != "true":
    st.warning("Invitation acceptance is temporarily disabled pending database migration validation.")
    st.stop()

if claims.get("email_verified") is not True or not identity.email:
    st.error("Your identity provider must confirm that your email address is verified.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
if not database_url:
    st.error("Invitation service is unavailable.")
    st.stop()

with st.form("accept_invitation_form"):
    token = st.text_input("Invitation token", type="password", help="Paste the one-time token shared by your organization administrator.")
    submitted = st.form_submit_button("Accept invitation", type="primary")

if submitted:
    try:
        import psycopg
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            accepted = accept_invitation(
                conn,
                verified_idp_subject=identity.subject,
                verified_email=identity.email,
                email_verified=claims.get("email_verified") is True,
                token=token,
            )
        st.success("Invitation accepted. Your organization membership is now active.")
        st.caption(f"Assigned role: {accepted.role.title()}")
        st.info("Return to the main SentinelFlow workspace and select your organization.")
    except TenantContextError:
        st.error("This invitation is invalid, expired, already used, or does not match your verified account.")
    except Exception:
        st.error("Invitation acceptance failed. No partial membership change was committed.")

st.caption("The invitation token is used only for this request and is never displayed back to the browser.")
