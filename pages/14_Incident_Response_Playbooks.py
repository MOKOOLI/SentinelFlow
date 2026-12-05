from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.incident_response import build_response_plan  # noqa: E402
from sentinelflow.risk_cases import list_risk_cases  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402

st.set_page_config(page_title="Incident Response | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 10% 0%,#183449 0%,#0a1421 52%,#08111c 100%);}
.response-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
.response-step {background:#102236;border:1px solid #29445a;border-radius:12px;padding:15px;margin:9px 0;}
.response-meta {color:#8fa9bd;font-size:0.82rem;letter-spacing:.04em;text-transform:uppercase;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Incident Response Playbooks")
st.caption("Severity-scaled guidance · human approval · no automated containment")
st.markdown(
    '<div class="response-hero"><b>From detection to disciplined response</b><br>'
    '<span style="color:#9bb0c2">Generate a structured checklist from an existing risk case. Every operational action remains with an authorized human operator.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view incident playbooks.")
    st.stop()

try:
    identity = validate_identity_claims(st.user.to_dict())
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
tenant_id = st.session_state.get("sentinelflow_selected_tenant")
if not database_url or not tenant_id:
    st.error("Select an organization in the main workspace first.")
    st.stop()

try:
    with __import__("psycopg").connect(database_url, connect_timeout=5) as conn:
        load_tenant_context(conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
        cases = list_risk_cases(conn, limit=200)
    active_cases = [case for case in cases if case.status not in {"resolved", "false_positive"}]
    p1 = sum(case.severity.lower() == "high" for case in active_cases)
    p2 = sum(case.severity.lower() == "medium" for case in active_cases)
    p3 = sum(case.severity.lower() == "low" for case in active_cases)
    a, b, c, d = st.columns(4)
    a.metric("Active cases", len(active_cases))
    b.metric("P1 · High", p1)
    c.metric("P2 · Medium", p2)
    d.metric("P3 · Low", p3)

    if not cases:
        st.info("No persistent risk cases are available in this organization yet. Register findings from Risk Case Management first.")
        st.stop()

    selected = st.selectbox(
        "Select a risk case",
        cases,
        format_func=lambda case: f"{case.severity.upper()} · {case.title} · {case.status.replace('_', ' ').title()}",
    )
    plan = build_response_plan(selected)
    if plan is None:
        st.success("This case is closed. No active response checklist is generated.")
    else:
        left, right = st.columns([3, 1])
        with left:
            st.subheader(plan.title)
            st.caption(f"Case reference: {plan.case_id}")
        with right:
            st.metric("Response priority", plan.priority)
        st.markdown("### Response checklist")
        for index, step in enumerate(plan.steps, start=1):
            st.markdown(
                f'<div class="response-step"><div class="response-meta">STEP {index:02d} · {step.owner}</div>'
                f'<b>{step.title}</b><br><span style="color:#c3d2df">{step.instruction}</span></div>',
                unsafe_allow_html=True,
            )
        st.warning(
            "Guidance only: SentinelFlow has not executed containment, changed access, revoked sessions, "
            "sent notifications or contacted external systems. Follow your organization’s approval and change-control process."
        )
except TenantContextError:
    st.error("Your verified organization membership does not permit access to these cases.")
    st.stop()
except Exception:
    st.error("Incident response data is unavailable. Verify that the approved risk-case migration is applied.")
    st.stop()

st.caption("Plans are deterministic templates based on case severity and status. They are not a substitute for your incident-response policy or security team's judgment.")
