from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.risk_cases import sync_risk_findings  # noqa: E402
from sentinelflow.security_correlation import correlate_security_events  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.threat_detection import load_detection_events  # noqa: E402

st.set_page_config(page_title="Security Correlation | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.correlation-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Security Correlation Engine")
st.caption("Cross-signal correlation · actor-and-time grouping · analyst-led incident review")
st.markdown(
    '<div class="correlation-hero"><b>Turn scattered alerts into a coherent review story</b><br>'
    '<span style="color:#9bb0c2">Signals are correlated only when they share the same pseudonymous actor and overlap within a rolling 24-hour window.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view security correlation.")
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

st.markdown("### Correlation policy")
st.info(
    "A correlated incident requires at least two distinct signal families for the same actor: "
    "a burst of 5+ access denials within 15 minutes, 8+ invitations within 60 minutes, "
    "or one or more privilege/membership changes, all inside the same rolling 24-hour review period."
)
st.caption("The scan reads up to 5,000 tenant audit events from the preceding seven days. If the query reaches that limit, all correlation results are suppressed because evidence may be incomplete.")

try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        events = load_detection_events(conn, hours=168, limit=5000)
    snapshot = correlate_security_events(events, sample_limit=5000)
except TenantContextError:
    st.error("Your verified organization membership does not permit security correlation.")
    st.stop()
except Exception:
    st.error("Security correlation is unavailable. No unscoped or synthetic fallback is shown.")
    st.stop()

a, b, c, d = st.columns(4)
a.metric("Events scanned", f"{snapshot.scanned_events:,}")
b.metric("Actors reviewed", snapshot.actors_reviewed)
c.metric("Correlated incidents", len(snapshot.incidents))
d.metric("High severity", sum(item.severity == "high" for item in snapshot.incidents))

if snapshot.sample_limited:
    st.warning("The scan reached the 5,000-event limit. Correlations are suppressed until a complete sample is available.")
elif not snapshot.incidents:
    st.success("No multi-family actor-and-time correlation met the current policy.")
else:
    st.markdown("### Correlated incident queue")
    rows = [{
        "Severity": item.severity.upper(),
        "Score": item.score,
        "Actor reference": item.actor_ref,
        "Signal families": len(item.signal_families),
        "Evidence events": item.event_count,
        "Signals": ", ".join(item.signal_families),
    } for item in snapshot.incidents]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    for item in snapshot.incidents:
        with st.expander(
            f"{item.severity.upper()} · {item.score}/100 · {item.title} · {item.actor_ref}",
            expanded=item.severity == "high",
        ):
            st.write(f"**Review window:** 24 hours ending {item.detected_at.isoformat()}")
            st.write(f"**Pseudonymous actor:** {item.actor_ref}")
            st.write("**Correlated evidence:**")
            for family, count in item.signal_counts:
                st.write(f"- {family.replace('_', ' ').title()}: {count}")
            st.write(item.explanation)
            st.info(f"Recommended human review: {item.recommended_action}")

    if context.role in {Role.OWNER, Role.ADMIN, Role.AUDITOR}:
        st.markdown("### Create incident review cases")
        st.caption("Explicit action only. New cases are idempotent per actor per UTC day; existing case status and assignments are preserved.")
        if st.button("Create review cases for correlated incidents", type="primary"):
            try:
                with psycopg.connect(database_url, connect_timeout=5) as conn:
                    refreshed = load_tenant_context(
                        conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
                    )
                    created = sync_risk_findings(
                        conn, snapshot.incidents, opened_by=refreshed.user_id
                    )
                    conn.commit()
                st.success(f"{created} new incident review case(s) created.")
            except (TenantContextError, PermissionError):
                st.error("Your current organization role does not permit creating risk review cases.")
            except Exception:
                st.error("Incident review cases could not be saved. No success was assumed.")

st.markdown("### Interpretation and limitations")
st.markdown(
    "- Correlation is based on the same pseudonymous actor and overlapping time windows; it does not prove a causal chain.\n"
    "- Events from different actors are never combined. Actorless events are excluded from correlation.\n"
    "- Only three existing event families are correlated: access-denial bursts, invitation bursts and privilege/membership changes.\n"
    "- All evidence is read from the existing tenant-scoped security audit ledger."
)
st.caption(
    "This is deterministic event correlation, not attack attribution, ML, SIEM, or live IdP/device/network telemetry. "
    "No accounts are suspended, roles changed, requests blocked, or users contacted automatically."
)
