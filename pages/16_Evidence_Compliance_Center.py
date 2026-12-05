from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.evidence_pack import build_evidence_pack, verify_evidence_pack  # noqa: E402
from sentinelflow.executive_report import build_executive_report  # noqa: E402
from sentinelflow.risk_cases import list_risk_cases  # noqa: E402
from sentinelflow.tenant_audit import list_audit_events  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402

st.set_page_config(page_title="Evidence & Compliance | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 10% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.evidence-hero {background:linear-gradient(130deg,#142c42,#101c2b);border:1px solid #2a4960;border-radius:18px;padding:22px;}
.evidence-panel {background:#102236;border:1px solid #29465a;border-radius:14px;padding:16px;}
div[data-testid="stMetric"] {background:#102236;border:1px solid #28465c;padding:12px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Evidence & Compliance Center")
st.caption("Privacy-minimized evidence snapshots · executive PDF reporting · SHA-256 integrity check")
st.markdown(
    '<div class="evidence-hero"><b>Prepare an auditable snapshot of organizational security activity</b><br>'
    '<span style="color:#9db1c3">Combine recorded tenant security events and persistent risk-case metadata into a portable evidence package. Sensitive identifiers and free-text notes are excluded.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to access compliance evidence.")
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

period_days = st.selectbox("Evidence reporting period", [7, 30, 90, 180, 365], index=1)
st.caption("The package includes at most 200 audit events in the selected period and the latest 200 risk cases in their current state (case records are not period-filtered). It is a bounded snapshot, not a complete legal or regulatory record.")

try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        load_tenant_context(conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id))
        audit_events = list_audit_events(conn, days=period_days, limit=200, offset=0)
        risk_cases = list_risk_cases(conn, limit=200)

    pack = build_evidence_pack(
        tenant_ref=str(tenant_id),
        audit_events=audit_events,
        risk_cases=risk_cases,
        period_days=period_days,
        generated_at=datetime.now(timezone.utc),
    )
    if not verify_evidence_pack(pack):
        st.error("Evidence package integrity validation failed. Export is disabled.")
        st.stop()

    audit_count = pack["scope"]["audit_event_count"]
    case_count = pack["scope"]["risk_case_count"]
    active_count = sum(case.status not in {"resolved", "false_positive"} for case in risk_cases)
    high_count = sum(case.status not in {"resolved", "false_positive"} and case.severity.lower() == "high" for case in risk_cases)

    a, b, c, d = st.columns(4)
    a.metric("Audit events", audit_count)
    b.metric("Risk cases", case_count)
    c.metric("Active cases", active_count)
    d.metric("High severity", high_count)

    st.markdown("### Package integrity")
    st.markdown('<div class="evidence-panel">', unsafe_allow_html=True)
    st.write("**Algorithm:** SHA-256")
    st.write("**Generated (UTC):**", pack["generated_at_utc"])
    st.write("**Digest:**")
    st.code(pack["integrity"]["digest"], language="text")
    st.success("The exported payload currently matches its SHA-256 digest.")
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("### Included evidence")
    left, right = st.columns(2)
    with left:
        st.markdown("**Security audit events**")
        st.write("Event type, timestamp, pseudonymous actor/target references and allowlisted role metadata.")
        st.write(f"{audit_count} event record(s) included.")
    with right:
        st.markdown("**Risk case metadata**")
        st.write("Rule ID, severity, risk score, status, pseudonymous references and timestamps.")
        st.write(f"{case_count} case record(s) included.")

    st.markdown("### Privacy exclusions")
    for item in pack["coverage"]["excluded"]:
        st.markdown(f"- {item}")

    col_json, col_pdf = st.columns(2)
    with col_json:
        st.download_button(
            "↓ Export evidence package (JSON)",
            data=json.dumps(pack, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="sentinelflow-evidence-pack.json",
            mime="application/json",
            type="primary",
            use_container_width=True,
        )
    with col_pdf:
        pdf_bytes = build_executive_report(pack)
        st.download_button(
            "↓ Download executive report (PDF)",
            data=pdf_bytes,
            file_name="sentinelflow-executive-security-report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
except TenantContextError:
    st.error("Your verified organization membership does not permit evidence access.")
    st.stop()
except Exception:
    st.error("Evidence data is unavailable. Verify that the approved risk-case and tenant-audit schemas are applied.")
    st.stop()

st.warning(
    "Integrity limitation: SHA-256 detects changes to this exported snapshot but does not prove who created it, "
    "when it existed, or that it was anchored on a blockchain. This is not a digital signature or compliance certification."
)
st.caption("The report is an operational management summary, not a legal opinion, independent audit or regulatory attestation. It is generated on demand from existing tenant-scoped records; no new database tables, migrations, background jobs, external integrations or production configuration changes are introduced.")
