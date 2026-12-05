from __future__ import annotations

import os
import sys
from urllib.parse import urlsplit
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.chain_verifier import ChainVerificationError  # noqa: E402
from sentinelflow.trust_dashboard import (  # noqa: E402
    inspect_rpc_provider,
    summarize_provider_health,
)

st.set_page_config(
    page_title="Enterprise Trust | SentinelFlow",
    page_icon="◈",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background:radial-gradient(ellipse at 10% 0%,#173247 0%,#0a1421 48%,#08111c 100%); }
    .trust-panel { background:linear-gradient(145deg,#142438,#101c2b);
      border:1px solid #29445a;border-radius:16px;padding:20px; }
    .muted { color:#91a7bc; }
    </style>
    """,
    unsafe_allow_html=True,
)
st.markdown("# ◈ Enterprise Trust Dashboard")
st.caption("Operational trust signals for SentinelFlow audit verification")

rpc_urls = [
    value.strip()
    for value in os.getenv("SENTINELFLOW_BASE_SEPOLIA_RPC_URLS", "").split(",")
    if value.strip()
]
rpc_hosts = [ (urlsplit(value).hostname or "").lower() for value in rpc_urls ]
if len(rpc_hosts) != len(set(rpc_hosts)):
    st.error("RPC endpoints must use distinct hostnames; duplicate providers are not independent.")
    rpc_urls = []

st.markdown(
    """
    <div class="trust-panel">
      <div style="color:#67dcca;font-size:11px;font-weight:700;letter-spacing:.14em">TRUST OPERATIONS</div>
      <h3 style="color:#f3f8fc;margin:8px 0">Provider health &amp; verification observability</h3>
      <p class="muted">Read-only checks, privacy-minimized history and explicit separation
      between configured infrastructure and verified live evidence.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

if "trust_checks" not in st.session_state:
    st.session_state["trust_checks"] = []

left, right, third = st.columns(3)
left.metric("RPC endpoints configured", len(rpc_urls))
right.metric("Checks in this session", len(st.session_state["trust_checks"]))
third.metric("Persistence", "Session only")

st.markdown("### RPC provider health")
if not rpc_urls:
    st.info(
        "Live monitoring is not configured. Set SENTINELFLOW_BASE_SEPOLIA_RPC_URLS "
        "to at least two comma-separated HTTPS endpoints with distinct hostnames."
    )
else:
    if st.button("Run provider health check", type="primary"):
        observations = []
        failures = 0
        for endpoint in rpc_urls:
            try:
                observations.append(inspect_rpc_provider(endpoint))
            except (ChainVerificationError, ValueError, TypeError):
                failures += 1
        summary = summarize_provider_health(observations)
        status = summary["status"]
        if failures:
            status = "provider_failure"
        entry = {
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "providers_configured": len(rpc_urls),
            "providers_responded": len(observations),
            "providers_failed": failures,
            "block_spread": summary["block_spread"],
            "observations": observations,
        }
        st.session_state["trust_checks"].insert(0, entry)
        st.session_state["trust_checks"] = st.session_state["trust_checks"][:25]

    if st.session_state["trust_checks"]:
        latest = st.session_state["trust_checks"][0]
        status = latest["status"]
        if status == "healthy":
            st.success("All configured providers report Base Sepolia and consistent block heights.")
        else:
            st.warning(f"Provider health requires attention: {status.replace('_', ' ')}")
        a, b, c = st.columns(3)
        a.metric("Providers responded", latest["providers_responded"])
        b.metric("Providers failed", latest["providers_failed"])
        c.metric(
            "Block-height spread",
            "N/A" if latest["block_spread"] is None else latest["block_spread"],
        )
        st.dataframe(
            [
                {
                    "Provider": f"RPC {index + 1}",
                    "Network": item["network"],
                    "Chain ID": item["chain_id"],
                    "Latest block": item["latest_block"],
                    "Health": "Healthy" if item["healthy"] else "Wrong network",
                }
                for index, item in enumerate(latest["observations"])
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("No health check has been run in this session.")

st.markdown("### Verification activity")
history = st.session_state["trust_checks"]
if history:
    st.dataframe(
        [
            {
                "Checked at (UTC)": item["checked_at_utc"],
                "Status": item["status"],
                "Providers": f'{item["providers_responded"]}/{item["providers_configured"]}',
                "Failures": item["providers_failed"],
                "Block spread": item["block_spread"],
            }
            for item in history
        ],
        use_container_width=True,
        hide_index=True,
    )
else:
    st.info("Verification history will appear here after a provider health check.")

st.markdown("### Trust scope & limitations")
st.warning(
    "Provider health is not proof that a particular certificate is valid. "
    "This dashboard currently monitors RPC chain identity and latest block height only. "
    "Certificate receipt verification remains a separate operation in Certificate Verifier."
)
st.caption(
    "Endpoint URLs are never displayed or stored in session history. No private keys, "
    "wallets, signing, transaction submission, customer data or persistent telemetry are used. "
    "A session reset clears this dashboard history."
)
