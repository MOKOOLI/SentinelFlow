from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.incident_response import build_response_plan, rank_active_cases, summarize_queue  # noqa: E402
from sentinelflow.risk_cases import list_case_history, list_risk_cases  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402

st.set_page_config(page_title="Incident Command | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#17334a 0%,#0b1725 48%,#08111c 100%);}
.command-hero {background:linear-gradient(120deg,#132d43,#101d2d);border:1px solid #29465d;border-radius:18px;padding:22px;margin-bottom:12px;}
.command-card {background:#102236;border:1px solid #2a465d;border-radius:13px;padding:15px;}
div[data-testid="stMetric"] {background:#102236;border:1px solid #28465c;padding:12px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Incident Command Center")
st.caption("Unified response queue · tenant-scoped cases · auditable review history")
st.markdown(
    '<div class="command-hero"><b>Operational clarity when every minute matters</b><br>'
    '<span style="color:#9db3c5">Prioritize active findings, identify ownership gaps and inspect the decision history. This workspace is read-only.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to access the command center.")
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
        all_cases = list_risk_cases(conn, limit=200)
    queue = rank_active_cases(all_cases)
    metrics = summarize_queue(all_cases)

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Active cases", metrics["active"])
    m2.metric("P1 · High", metrics["high"])
    m3.metric("P2 · Medium", metrics["medium"])
    m4.metric("Unassigned", metrics["unassigned"])
    m5.metric("Investigating", metrics["investigating"])

    if not all_cases:
        st.info("No risk cases have been registered for this organization.")
        st.stop()

    st.markdown("### Response queue")
    severity_filter = st.multiselect("Severity", ["high", "medium", "low"], default=["high", "medium", "low"])
    status_filter = st.multiselect("Status", ["open", "investigating"], default=["open", "investigating"])
    filtered = tuple(case for case in queue if case.severity.lower() in severity_filter and case.status in status_filter)

    if filtered:
        rows = [{
            "Priority": build_response_plan(case).priority,
            "Finding": case.title,
            "Severity": case.severity.upper(),
            "Score": case.risk_score,
            "Status": case.status.replace("_", " ").title(),
            "Assigned": (case.assigned_to[:8] + "…") if case.assigned_to else "Unassigned",
            "Updated": case.updated_at.strftime("%Y-%m-%d %H:%M UTC"),
            "Case ref": case.id[:8] + "…",
        } for case in filtered]
        st.dataframe(rows, use_container_width=True, hide_index=True)
        selected = st.selectbox(
            "Inspect case",
            filtered,
            format_func=lambda case: f"{case.severity.upper()} · {case.title} · {case.id[:8]}",
        )
        left, right = st.columns([1.2, 1])
        with left:
            st.markdown("#### Case overview")
            st.write("**Finding:**", selected.title)
            st.write("**Rule:**", selected.rule_id)
            st.write("**Severity / score:**", f"{selected.severity.upper()} / {selected.risk_score}")
            st.write("**Status:**", selected.status.replace("_", " ").title())
            st.write("**Assigned member:**", selected.assigned_to or "Unassigned")
            st.write("**Actor reference:**", selected.actor_ref)
            st.write("**Detected:**", selected.detected_at.strftime("%Y-%m-%d %H:%M UTC"))
            st.write("**Explanation:**", selected.explanation)
            st.write("**Recommended action:**", selected.recommended_action)
        with right:
            plan = build_response_plan(selected)
            st.markdown("#### Response plan")
            if plan:
                st.metric("Priority", plan.priority)
                for step in plan.steps:
                    st.markdown(f"**{step.title}** · {step.owner}")
                    st.caption(step.instruction)
            else:
                st.info("No active response plan for this closed case.")

        st.markdown("#### Case activity")
        with __import__("psycopg").connect(database_url, connect_timeout=5) as history_conn:
            load_tenant_context(history_conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
            history = list_case_history(history_conn, case_id=selected.id, limit=50)
        if history:
            for action, old_value, new_value, note, created_at in history:
                with st.expander(f"{action.replace('_', ' ').title()} · {created_at.strftime('%Y-%m-%d %H:%M UTC')}"):
                    if old_value is not None:
                        st.write("**Previous:**", old_value)
                    if new_value is not None:
                        st.write("**New:**", new_value)
                    if note:
                        st.write("**Review note:**", note)
        else:
            st.caption("No activity history has been recorded for this case.")
    else:
        st.info("No active cases match the selected filters.")

    st.caption("Queue is ordered by severity, risk score and update time. Counts and case details reflect the latest 200 records returned by the tenant-scoped case service.")
except TenantContextError:
    st.error("Your verified organization membership does not permit access to this workspace.")
    st.stop()
except Exception:
    st.error("Command center data is unavailable. Verify that the approved risk-case migration is applied.")
    st.stop()

st.caption("Read-only operational view. No status changes, assignments, notifications, containment actions or external calls are performed here.")
