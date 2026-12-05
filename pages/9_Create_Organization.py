from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_organization import create_organization, provision_verified_user  # noqa: E402

st.set_page_config(page_title="Create Organization | SentinelFlow", page_icon="◈", layout="centered")
st.markdown(
    """
    <style>
    .stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 48%,#08111c 100%);}
    .onboard {background:linear-gradient(145deg,#142438,#101c2b);border:1px solid #29445a;border-radius:18px;padding:24px;}
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Create your organization")
st.caption("Set up a secure SentinelFlow workspace")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}

if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in with your configured organization identity provider first.")
    st.stop()

try:
    claims = st.user.to_dict()
    identity = validate_identity_claims(claims)
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

if claims.get("email_verified") is not True or not identity.email:
    st.error("A verified email address is required to create an organization.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
if not database_url:
    st.error("Organization setup is unavailable because the database is not configured.")
    st.stop()

st.markdown(
    '<div class="onboard"><div style="color:#67dcca;font-size:11px;font-weight:700;letter-spacing:.14em">WORKSPACE SETUP</div>'
    '<h3 style="color:#f3f8fc;margin:8px 0">Your organization starts here</h3>'
    '<p style="color:#91a7bc">Your verified account becomes the initial Owner. You can invite teammates and transfer ownership later.</p></div>',
    unsafe_allow_html=True,
)
with st.form("create_organization_form"):
    display_name = st.text_input("Organization name", placeholder="Acme Support")
    slug = st.text_input("Workspace slug", placeholder="acme-support", help="Lowercase letters, numbers and hyphens; 3–64 characters.")
    submitted = st.form_submit_button("Create secure workspace", type="primary")

if submitted:
    try:
        import psycopg
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            owner_id = provision_verified_user(
                conn,
                verified_idp_subject=identity.subject,
                verified_email=identity.email,
                email_verified=claims.get("email_verified") is True,
                display_name=identity.display_name,
            )
            created = create_organization(
                conn, owner_user_id=owner_id, slug=slug, display_name=display_name
            )
        st.session_state["sentinelflow_selected_tenant"] = created.tenant_id
        st.success(f"{created.display_name} is ready. You are its initial Owner.")
        st.caption(f"Workspace: {created.slug} · Owner access established")
        st.page_link("app.py", label="Open SentinelFlow workspace", icon=":material/dashboard:")
    except ValueError as exc:
        st.error(str(exc))
    except Exception:
        st.error("Organization setup failed. No partial organization or Owner membership was committed.")

st.caption("The Owner role is assigned server-side from your verified identity; it cannot be selected in this form.")
