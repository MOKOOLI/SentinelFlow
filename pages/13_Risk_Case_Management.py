from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.risk_cases import list_risk_cases, list_case_history, sync_risk_findings, update_risk_case  # noqa: E402
from sentinelflow.threat_detection import evaluate_threats, load_detection_events  # noqa: E402

st.set_page_config(page_title="Risk Case Management | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.case-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)
st.markdown("# ◈ Risk Case Management")
st.caption("Persistent investigations · reviewer assignment · immutable decision history")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to manage risk cases.")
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
        tenant_context = load_tenant_context(conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
        cases = list_risk_cases(conn, limit=200)
        a, b, c, d = st.columns(4)
        a.metric("Total cases", len(cases))
        b.metric("Open", sum(case.status == "open" for case in cases))
        c.metric("Investigating", sum(case.status == "investigating" for case in cases))
        d.metric("Resolved", sum(case.status in {"resolved", "false_positive"} for case in cases))
        st.markdown('<div class="case-hero"><b>Investigation workspace</b><br><span style="color:#9bb0c2">Risk findings are stored per organization. Re-running detection does not overwrite existing case decisions.</span></div>', unsafe_allow_html=True)
        can_manage = tenant_context.role.value in {"owner", "admin", "auditor"}
        if can_manage:
            if st.button("↻ Detect and register new findings", type="primary"):
                events = load_detection_events(conn, hours=168)
                snapshot = evaluate_threats(events)
                created = sync_risk_findings(conn, snapshot.findings, opened_by=tenant_context.user_id)
                conn.commit()
                st.success(f"{created} new case(s) registered. Existing cases were preserved.")
                st.rerun()
        else:
            st.info("Read-only access: Analysts can review cases and history, but cannot create or change cases.")
        status_filter = st.selectbox("Filter cases", ["all", "open", "investigating", "resolved", "false_positive"])
        visible = [case for case in cases if status_filter == "all" or case.status == status_filter]
        if not visible:
            st.info("No cases match this filter. Run detection to register findings.")
        for case in visible:
            label = f"{case.severity.upper()} · {case.risk_score}/100 · {case.title} · {case.status.replace('_',' ').title()}"
            with st.expander(label):
                st.write(f"**Rule:** {case.rule_id}  ·  **Actor reference:** {case.actor_ref}")
                st.write(f"**Detected (UTC):** {case.detected_at.isoformat()}")
                st.write(case.explanation)
                st.info(f"Recommended action: {case.recommended_action}")
                if can_manage:
                    with st.form(f"case_form_{case.id}"):
                        new_status = st.selectbox("Case status", ["open", "investigating", "resolved", "false_positive"], index=["open", "investigating", "resolved", "false_positive"].index(case.status))
                        assignee = st.text_input("Assignee user UUID (optional)", value=case.assigned_to or "")
                        note = st.text_area("Review note (optional, max 1000 characters)", max_chars=1000)
                        submitted = st.form_submit_button("Save review")
                    if submitted:
                        try:
                            with __import__("psycopg").connect(database_url, connect_timeout=5) as write_conn:
                                load_tenant_context(write_conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
                                update_risk_case(write_conn, case_id=case.id, status=new_status, assigned_to=assignee.strip() or None, note=note.strip() or None)
                                write_conn.commit()
                            st.success("Review decision saved.")
                            st.rerun()
                        except PermissionError:
                            st.error("Your role cannot update risk cases.")
                        except (ValueError, LookupError, TenantContextError) as exc:
                            st.error(str(exc))
                history = list_case_history(conn, case_id=case.id)
                with st.expander("Decision history"):
                    if not history:
                        st.caption("No review actions recorded yet.")
                    for action, old, new, comment, created_at in history:
                        st.write(f"{created_at.isoformat()} · {action} · {old or '—'} → {new or '—'}")
                        if comment:
                            st.caption(comment)
except TenantContextError:
    st.error("Your verified organization membership does not permit access to these cases.")
    st.stop()
except Exception:
    st.error("Risk case storage is unavailable. Verify that the approved migration has been applied.")
    st.stop()

st.caption("Case notes are visible to authorized members of this organization. Do not enter passwords, invitation tokens, customer message content or other secrets.")
