from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.behavioral_anomaly import detect_behavioral_anomalies  # noqa: E402
from sentinelflow.risk_cases import sync_risk_findings  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.threat_detection import load_detection_events  # noqa: E402

st.set_page_config(page_title="Behavioral Anomaly Detection | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.behavior-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
.behavior-panel {background:#102236;border:1px solid #29465a;border-radius:14px;padding:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Behavioral Anomaly Detection")
st.caption("Per-actor baselines · explainable activity surges · analyst-controlled case creation")
st.markdown(
    '<div class="behavior-hero"><b>Find meaningful deviations from established activity</b><br>'
    '<span style="color:#9bb0c2">Each actor is compared with their own recent history. New or low-activity actors are not flagged simply for being different.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view behavioral analytics.")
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

st.markdown("### Detection policy")
st.info(
    "The detector compares the latest rolling 24-hour window with six preceding 24-hour windows for each pseudonymous actor. "
    "A signal requires at least 6 baseline events across 3 prior windows, at least 8 current events, and a current rate at least 3× the actor's own baseline."
)
st.caption("The scan reads up to 5,000 events from the preceding seven days. If the query reaches that limit, historical coverage may be incomplete and anomaly findings are suppressed.")

try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        events = load_detection_events(conn, hours=168, limit=5000)
    snapshot = detect_behavioral_anomalies(events, sample_limit=5000)
except TenantContextError:
    st.error("Your verified organization membership does not permit behavioral analytics.")
    st.stop()
except Exception:
    st.error("Behavioral analytics is unavailable. No unscoped or synthetic fallback is shown.")
    st.stop()

a, b, c, d = st.columns(4)
a.metric("Events scanned", f"{snapshot.scanned_events:,}")
b.metric("Actors evaluated", snapshot.actors_evaluated)
c.metric("Actors without baseline", snapshot.actors_without_baseline)
d.metric("Anomalies", len(snapshot.findings))

if snapshot.sample_limited:
    st.warning("The scan reached the 5,000-event limit. Findings are suppressed because the historical baseline may be incomplete.")
elif not snapshot.findings:
    st.success("No actor-specific activity surge met the detection threshold.")
else:
    st.markdown("### Analyst review queue")
    rows = [{
        "Severity": item.severity.upper(),
        "Score": item.score,
        "Actor reference": item.actor_ref,
        "Current 24h events": item.current_event_count,
        "Baseline / 24h": item.baseline_daily_average,
        "Surge": f"{item.surge_multiplier:.1f}×",
    } for item in snapshot.findings]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    for index, item in enumerate(snapshot.findings):
        label = f"{item.severity.upper()} · {item.score}/100 · {item.title} · {item.actor_ref}"
        with st.expander(label, expanded=item.severity == "high"):
            st.write(f"**Detected (UTC):** {item.detected_at.isoformat()}")
            st.write(f"**Current activity:** {item.current_event_count} events in 24 hours")
            st.write(f"**Historical baseline:** {item.baseline_daily_average:.2f} events per 24 hours")
            st.write(f"**Relative increase:** {item.surge_multiplier:.1f}×")
            st.write(item.explanation)
            st.info(f"Suggested human review: {item.recommended_action}")

    if context.role in {Role.OWNER, Role.ADMIN, Role.AUDITOR}:
        st.markdown("### Create persistent review cases")
        st.caption("This is an explicit write action. Findings are inserted idempotently; existing case status and assignments are not overwritten.")
        if st.button("Create review cases for these findings", type="primary"):
            try:
                with psycopg.connect(database_url, connect_timeout=5) as conn:
                    refreshed = load_tenant_context(
                        conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
                    )
                    created = sync_risk_findings(
                        conn, snapshot.findings, opened_by=refreshed.user_id
                    )
                    conn.commit()
                st.success(f"{created} new review case(s) created. Existing cases were left unchanged.")
            except (TenantContextError, PermissionError):
                st.error("Your current organization role does not permit creating risk review cases.")
            except Exception:
                st.error("Review cases could not be saved. No success was assumed.")

st.markdown("### Method and limitations")
st.markdown(
    "- Baselines are actor-specific and use pseudonymous actor references from the tenant audit pipeline.\n"
    "- New actors and actors with sparse historical activity are excluded rather than labelled anomalous.\n"
    "- High severity requires at least 15 current events and a 5× increase; other qualifying surges are Medium.\n"
    "- The detector uses event volume only. It does not infer intent, identify compromised accounts, or establish that activity is malicious."
)
st.caption(
    "This is a deterministic heuristic, not machine learning, UEBA certification, SIEM, or live IdP/device/network telemetry. "
    "No accounts are suspended, roles changed, requests blocked, or users contacted automatically."
)
