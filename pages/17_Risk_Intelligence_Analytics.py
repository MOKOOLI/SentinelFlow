from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.risk_analytics import analyze_risk_trends  # noqa: E402
from sentinelflow.risk_cases import list_risk_cases  # noqa: E402
from sentinelflow.tenant_audit import list_audit_events  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402

st.set_page_config(page_title="Risk Intelligence | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.intel-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
.intel-panel {background:#102236;border:1px solid #29465a;border-radius:14px;padding:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Risk Intelligence & Trend Analytics")
st.caption("Tenant-scoped activity trends · transparent directional estimates · human-led decisions")
st.markdown(
    '<div class="intel-hero"><b>Understand how security activity is changing</b><br>'
    '<span style="color:#9bb0c2">Compare recent activity with the earlier baseline, inspect sensitive-event trends and review current open-case exposure.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view risk intelligence.")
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

window_days = st.selectbox(
    "Analysis period",
    [14, 30, 90, 180, 365],
    index=1,
    format_func=lambda value: f"Last {value} days",
)
st.caption("Analysis is limited to the latest 200 audit events and up to 200 severity-prioritized risk cases returned for this organization. If the event sample reaches its limit, directional forecasting is disabled.")

try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        load_tenant_context(conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
        audit_events = list_audit_events(conn, days=window_days, limit=200, offset=0)
        risk_cases = list_risk_cases(conn, limit=200)

    analysis = analyze_risk_trends(
        audit_events, risk_cases, window_days=window_days,
        event_limit=200, case_limit=200,
    )
except TenantContextError:
    st.error("Your verified organization membership does not permit risk analytics.")
    st.stop()
except Exception:
    st.error("Risk analytics is unavailable. No unscoped or synthetic fallback is shown.")
    st.stop()

direction_label = {
    "increasing": "Increasing",
    "decreasing": "Decreasing",
    "stable": "Relatively stable",
}[analysis.direction]
trend_delta = (
    f"{analysis.direction_delta:+.3f} sensitive events/day"
    if analysis.direction_delta else "No material baseline difference"
)

a, b, c, d = st.columns(4)
a.metric("Audit events", analysis.total_events)
b.metric("Sensitive events", analysis.sensitive_events)
c.metric("Active risk cases", analysis.active_cases)
d.metric("Activity direction", direction_label, trend_delta)

st.markdown("### Activity timeline")
chart_data = pd.DataFrame([
    {
        "Day": point.day,
        "All audit events": point.total_events,
        "Sensitive security events": point.sensitive_events,
    }
    for point in analysis.daily
]).set_index("Day")
st.line_chart(chart_data, use_container_width=True)

st.markdown("### Baseline comparison")
left, right = st.columns(2)
with left:
    st.metric("Earlier-period daily average", f"{analysis.baseline_daily_average:.2f}")
with right:
    st.metric("Recent-period daily average", f"{analysis.recent_daily_average:.2f}")

st.markdown("### Seven-day directional estimate")
if analysis.projected_sensitive_events_next_7d is None:
    st.warning(analysis.forecast_reason)
else:
    st.markdown('<div class="intel-panel">', unsafe_allow_html=True)
    st.metric(
        "Projected sensitive-event volume",
        f"{analysis.projected_sensitive_events_next_7d:.1f}",
        help="Directional count estimate from a simple linear trend; not a probability of compromise.",
    )
    st.write(f"**Confidence label:** {analysis.forecast_confidence.replace('_', ' ').title()}")
    st.write(analysis.forecast_reason)
    st.markdown("</div>", unsafe_allow_html=True)

st.markdown("### Current open-case exposure")
x, y, z, w = st.columns(4)
x.metric("High", analysis.severity_counts["high"])
y.metric("Medium", analysis.severity_counts["medium"])
z.metric("Low", analysis.severity_counts["low"])
w.metric("Other", analysis.severity_counts["other"])
st.caption("Case severity counts describe current states of the returned severity-prioritized cases; they are not historical trends and are not restricted to the selected audit-event period.")

if analysis.event_sample_limited or analysis.case_sample_limited:
    st.warning("At least one query returned its full 200-record limit. Counts may be incomplete; event forecasting is suppressed when the audit-event sample is capped.")
if analysis.case_sample_limited:
    st.caption("The case exposure summary is based on a capped sample and may not represent every active case.")

st.markdown("### How this analysis works")
st.info(
    "Sensitive activity includes access denials, membership invitations, role changes, member suspension/reactivation and ownership transfers. "
    "The directional estimate uses ordinary least-squares linear regression over daily event counts. It is intentionally simple and explainable."
)
st.caption(
    "This is not machine-learning threat detection, breach-probability scoring, SIEM telemetry or a security guarantee. "
    "Sparse data, capped samples and changing operational patterns can make projections unreliable. No automated containment or access changes are performed."
)
