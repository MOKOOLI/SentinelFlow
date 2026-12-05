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
from sentinelflow.threat_detection import evaluate_threats, load_detection_events  # noqa: E402

st.set_page_config(page_title="Threat & Risk Engine | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.risk-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
.risk-note {color:#9bb0c2;font-size:0.9rem;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)
st.markdown("# ◈ Threat Detection & Risk Engine")
st.caption("Explainable rule-based detection · tenant-scoped evidence · human review")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view threat signals.")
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

hours = st.selectbox("Analysis window", [24, 72, 168], index=2, format_func=lambda value: {24:"Last 24 hours",72:"Last 3 days",168:"Last 7 days"}[value])
if st.button("↻ Run risk analysis", type="primary"):
    st.session_state.pop("sf_risk_snapshot", None)

try:
    with __import__("psycopg").connect(database_url, connect_timeout=5) as conn:
        load_tenant_context(conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
        events = load_detection_events(conn, hours=hours)
    snapshot = evaluate_threats(events)
    st.session_state.sf_risk_snapshot = {
        "hours": hours,
        "scanned": snapshot.scanned_events,
        "high": snapshot.high_count,
        "medium": snapshot.medium_count,
        "findings": [{
            "key": item.finding_key, "rule": item.rule_id, "title": item.title,
            "severity": item.severity, "score": item.score,
            "actor": item.actor_ref, "at": item.detected_at.isoformat(),
            "count": item.event_count, "explanation": item.explanation,
            "action": item.recommended_action,
        } for item in snapshot.findings],
    }
except TenantContextError:
    st.error("Your verified organization membership does not permit threat analysis.")
    st.stop()
except Exception:
    st.error("The risk analysis service is temporarily unavailable. No unscoped fallback is shown.")
    st.stop()

snapshot_data = st.session_state.get("sf_risk_snapshot")
if snapshot_data is None or snapshot_data["hours"] != hours:
    st.info("Run analysis to calculate a fresh risk snapshot for the selected window.")
    st.stop()

a, b, c, d = st.columns(4)
a.metric("Events scanned", f"{snapshot_data['scanned']:,}")
b.metric("High risk", snapshot_data["high"])
c.metric("Medium risk", snapshot_data["medium"])
d.metric("Findings", len(snapshot_data["findings"]))

st.markdown('<div class="risk-hero"><b>Risk review queue</b><div class="risk-note">Signals are generated from recorded organization audit events. A finding is an investigation lead, not proof of malicious activity. Review decisions below are session-only and are not written to the audit ledger.</div></div>', unsafe_allow_html=True)
if not snapshot_data["findings"]:
    st.success("No rule thresholds were triggered in the selected audit window.")
else:
    for finding in snapshot_data["findings"]:
        label = f"{finding['severity'].upper()} · {finding['score']}/100 · {finding['title']}"
        with st.expander(label, expanded=finding["severity"] == "high"):
            st.write(f"**Rule:** {finding['rule']}  ·  **Actor reference:** {finding['actor']}")
            st.write(f"**Detected (UTC):** {finding['at']}  ·  **Related events:** {finding['count']}")
            st.write(finding["explanation"])
            st.info(f"Suggested human action: {finding['action']}")
            decision_key = f"sf_risk_review_{finding['key']}"
            st.selectbox("Review disposition (this session only)", ["Needs review", "Confirmed expected", "Escalate for investigation", "False positive"], key=decision_key)

st.markdown("### Detection coverage")
st.info("Current rules: repeated access denials (5+ in 15 minutes), membership/role-change bursts (3+ in 60 minutes), invitation bursts (8+ in 60 minutes), Admin-role grants, and ownership transfers.")
st.caption("Not connected: IdP sign-in failures, IP reputation, device posture, network flows, endpoint telemetry or live streaming alerts. The engine is deterministic and explainable; it does not automatically suspend accounts, change roles, block requests or contact users.")
