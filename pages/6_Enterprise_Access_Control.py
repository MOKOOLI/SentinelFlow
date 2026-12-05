from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.tenant_access import Permission, Role, permissions_for_role  # noqa: E402

st.set_page_config(
    page_title="Access Control | SentinelFlow",
    page_icon="◈",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 48%,#08111c 100%); }
    .access-panel { background:linear-gradient(145deg,#142438,#101c2b);
      border:1px solid #29445a;border-radius:16px;padding:20px; }
    .muted { color:#91a7bc; }
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Enterprise Access Control")
st.caption("Tenant-scoped roles and permissions")

st.markdown(
    """
    <div class="access-panel">
      <div style="color:#67dcca;font-size:11px;font-weight:700;letter-spacing:.14em">IDENTITY & GOVERNANCE</div>
      <h3 style="color:#f3f8fc;margin:8px 0">Least-privilege access model</h3>
      <p class="muted">A permission policy foundation for isolated enterprise workspaces.
      This page is a policy preview, not a live user or identity management console.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

role_descriptions = {
    Role.OWNER: "Full workspace authority, including billing and ownership-level controls.",
    Role.ADMIN: "Operational administration and member management; no billing ownership.",
    Role.AUDITOR: "Read-only access to audit evidence and approved exports.",
    Role.ANALYST: "Ticket analysis and triage with audit visibility.",
}

for role in Role:
    permissions = sorted(permission.value for permission in permissions_for_role(role))
    with st.expander(f"{role.value.title()} — {len(permissions)} permissions", expanded=role == Role.OWNER):
        st.write(role_descriptions[role])
        st.write(" · ".join(permissions))

st.markdown("### Permission catalog")
st.dataframe(
    [
        {"Permission": permission.value, "Description": permission.name.replace("_", " ").title()}
        for permission in Permission
    ],
    use_container_width=True,
    hide_index=True,
)

st.warning(
    "Production access is not enabled by this policy preview. Authentication, trusted "
    "membership storage, tenant-scoped database queries, and PostgreSQL row-level security "
    "must be integrated and tested before real customer workspaces are exposed."
)
st.caption(
    "No users, memberships, invitations, customer records, or role changes are created or stored here."
)
