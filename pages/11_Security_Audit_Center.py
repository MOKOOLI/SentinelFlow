from __future__ import annotations

import csv
import io
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_audit import (  # noqa: E402
    EVENT_TYPES, export_audit_rows, get_audit_summary, list_audit_events,
)
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402

st.set_page_config(page_title="Security Audit Center | SentinelFlow", page_icon="◈", layout="wide")
st.markdown(
    """
    <style>
    .stApp {background:radial-gradient(ellipse at 10% 0%,#183449 0%,#0a1421 48%,#08111c 100%);}
    .audit-panel {background:linear-gradient(145deg,#142438,#101c2b);border:1px solid #29445a;border-radius:16px;padding:18px;}
    div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Security & Audit Center")
st.caption("Tenant-scoped security events · privacy-minimized reporting · exportable evidence")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view organization audit events.")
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
    st.error("Select an organization in the main workspace first.")
    st.stop()


def with_audit_connection(operation):
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        return operation(conn)


try:
    summary = with_audit_connection(get_audit_summary)
except TenantContextError:
    st.error("Your verified organization membership does not permit audit access.")
    st.stop()
except Exception:
    st.error("The organization audit service is temporarily unavailable.")
    st.stop()

m1, m2, m3, m4 = st.columns(4)
m1.metric("Recorded events", f"{summary.total:,}", "Current organization")
m2.metric("Last 24 hours", f"{summary.last_24_hours:,}", "Recent activity")
m3.metric("Last 7 days", f"{summary.last_7_days:,}", "Rolling window")
m4.metric("Access denials · 7d", f"{summary.access_denied_7_days:,}", "Recorded denial events")

st.markdown('<div class="audit-panel"><b>Audit activity explorer</b><br><span style="color:#91a7bc">Events are read from the organization security ledger. Raw user IDs, invitation tokens and unrestricted JSON details are never displayed or exported.</span></div>', unsafe_allow_html=True)
with st.form("audit_filters"):
    f1, f2, f3 = st.columns([2, 1, 1])
    event_choice = f1.selectbox("Event category", ["All events", *EVENT_TYPES])
    days = f2.selectbox("Time range", [7, 30, 90, 180, 365], index=1)
    page_size = f3.selectbox("Rows per page", [25, 50, 100, 200], index=1)
    submitted = st.form_submit_button("Apply filters", type="primary")
if "sf_audit_filters" not in st.session_state:
    st.session_state.sf_audit_filters = {"event": "All events", "days": 30, "size": 50}
if submitted:
    st.session_state.sf_audit_filters = {
        "event": event_choice, "days": days, "size": page_size
    }
filters = st.session_state.sf_audit_filters
event_filter = None if filters["event"] == "All events" else filters["event"]
if "sf_audit_page" not in st.session_state:
    st.session_state.sf_audit_page = 0

try:
    events = with_audit_connection(lambda conn: list_audit_events(
        conn, event_type=event_filter, days=filters["days"],
        limit=filters["size"], offset=st.session_state.sf_audit_page * filters["size"],
    ))
except Exception:
    st.error("Audit events could not be loaded. No unfiltered fallback is shown.")
    st.stop()

if events:
    labels = {
        "organization_created": "Organization created",
        "owner_transferred": "Ownership transferred",
        "member_invited": "Member invited",
        "invitation_accepted": "Invitation accepted",
        "member_role_changed": "Member role changed",
        "member_suspended": "Member suspended",
        "member_reactivated": "Member reactivated",
        "resource_access_denied": "Resource access denied",
        "settings_changed": "Organization settings changed",
    }
    frame = pd.DataFrame([{
        "Time (UTC)": e.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),
        "Event": labels.get(e.event_type, "Other event"),
        "Actor reference": e.actor_ref or "System",
        "Target": e.target_type or "—",
        "Target reference": e.target_ref or "—",
        "Safe details": " · ".join(f"{k}: {v}" for k, v in e.details.items()) or "—",
    } for e in events])
    st.dataframe(frame, use_container_width=True, hide_index=True)
    export_rows = export_audit_rows(events)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(export_rows[0].keys()))
    writer.writeheader()
    writer.writerows(export_rows)
    st.download_button(
        "↓ Export this page (privacy-minimized CSV)",
        data=buffer.getvalue().encode("utf-8"),
        file_name="sentinelflow-security-audit.csv",
        mime="text/csv",
    )
else:
    st.info("No matching organization security events were found in this time range.")

left, right = st.columns(2)
with left:
    if st.button("← Previous page", disabled=st.session_state.sf_audit_page == 0):
        st.session_state.sf_audit_page -= 1
        st.rerun()
with right:
    if st.button("Next page", disabled=len(events) < filters["size"]):
        st.session_state.sf_audit_page += 1
        st.rerun()

st.markdown("### Audit coverage")
st.info("This center reports events currently written to sf_tenant_security_events: organization creation, invitations, membership changes, ownership transfer, access denials and settings changes. It is not a login/session monitoring system; authentication-provider sign-in logs and network/device telemetry are not connected.")
st.caption("Event history is read-only here. This screen does not modify memberships, trigger blockchain transactions, or send customer messages.")
