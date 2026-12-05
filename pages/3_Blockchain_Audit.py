from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.chain_verifier import (  # noqa: E402
    BASE_SEPOLIA_CHAIN_ID,
    ChainVerificationError,
    verify_deployment,
)
from sentinelflow.integrity import build_hash_chain, verify_hash_chain  # noqa: E402
from sentinelflow.anchor_reader import verify_onchain_root, verify_onchain_root_multi  # noqa: E402
from sentinelflow.receipt_verifier import verify_anchor_transaction  # noqa: E402
from sentinelflow.certificate import build_audit_certificate, certificate_json, certificate_pdf  # noqa: E402

st.set_page_config(
    page_title="Blockchain Audit | SentinelFlow",
    page_icon="◈",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background: radial-gradient(ellipse at 10% 0%, #173247 0%, #0a1421 48%, #08111c 100%); }
    h1,h2,h3 { letter-spacing:-.03em; }
    .audit-card { background:linear-gradient(145deg,#142438,#101c2b); border:1px solid #29445a;
      border-radius:15px; padding:17px 19px; min-height:112px; }
    .audit-label { color:#91a7bc; font-size:11px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; }
    .audit-value { color:#f3f8fc; font-size:27px; font-weight:700; margin-top:8px; }
    .audit-note { color:#67dcca; font-size:11px; margin-top:3px; }
    </style>
    """,
    unsafe_allow_html=True,
)


def metric_card(label: str, value: str, note: str) -> None:
    st.markdown(
        f'<div class="audit-card"><div class="audit-label">{label}</div>'
        f'<div class="audit-value">{value}</div><div class="audit-note">{note}</div></div>',
        unsafe_allow_html=True,
    )


st.markdown("# ◈ Blockchain Audit")
st.caption("Tamper-evident audit chain · Base Sepolia readiness · Read-only verification")
st.info(
    "Security boundary: this dashboard never requests a wallet or private key and "
    "cannot submit transactions. Only opaque audit commitments belong on-chain; "
    "customer messages, names, drafts, and ticket contents must remain off-chain."
)

audit_events = []
for item in st.session_state.get("audit", []):
    audit_events.append({
        "time": item.get("time", ""),
        "ticket": item.get("ticket", ""),
        "decision": item.get("decision", "audit_event"),
    })
for record in st.session_state.get("agent_run_records", []):
    audit_events.append({
        "occurred_at_utc": record.completed_at_utc,
        "ticket_ref": record.ticket_id,
        "event_type": f"agent_workflow.{record.status}",
    })

chain = build_hash_chain(audit_events)
chain_check = verify_hash_chain(chain)
rpc_url = os.getenv("SENTINELFLOW_BASE_SEPOLIA_RPC_URL", "").strip()
rpc_urls = [value.strip() for value in os.getenv("SENTINELFLOW_BASE_SEPOLIA_RPC_URLS", "").split(",") if value.strip()]
contract_address = os.getenv("SENTINELFLOW_AUDIT_REGISTRY_ADDRESS", "").strip()
rpc_configured = bool(rpc_url)
contract_configured = bool(contract_address)

c1, c2, c3, c4 = st.columns(4)
with c1:
    metric_card("Audit events", str(chain["entry_count"]), "Current Streamlit session")
with c2:
    metric_card("Local hash chain", "VALID" if chain_check["valid"] else "INVALID", "SHA-256 verification")
with c3:
    metric_card("Target network", "Base Sepolia", f"Chain ID {BASE_SEPOLIA_CHAIN_ID}")
with c4:
    metric_card("Contract address", "Configured" if contract_configured else "Not configured", "Address value is never displayed")

st.markdown("## Audit integrity")
if chain_check["valid"]:
    st.success(f"Local audit chain verified · root: {chain['chain_root']}")
else:
    st.error(f"Local chain verification failed: {chain_check.get('reason', 'unknown error')}")

if chain["entries"]:
    table = pd.DataFrame([{
        "Index": entry["index"],
        "Timestamp (UTC)": entry["occurred_at_utc"],
        "Event": entry["event_type"],
        "Ticket digest": entry["ticket_ref_hash"][:14] + "…",
        "Previous hash": entry["previous_hash"][:14] + "…",
        "Event hash": entry["event_hash"][:14] + "…",
    } for entry in chain["entries"]])
    st.dataframe(table, use_container_width=True, hide_index=True)
else:
    st.warning("No audit events are present in this session yet. Record a human review decision or run the workflow to populate the chain.")

st.download_button(
    "Export privacy-minimized audit chain (JSON)",
    data=json.dumps(chain, indent=2, ensure_ascii=False).encode("utf-8"),
    file_name="sentinelflow-audit-chain.json",
    mime="application/json",
    disabled=not chain_check["valid"],
)

st.markdown("## Base Sepolia connection")
left, right = st.columns(2)
with left:
    st.markdown("**Runtime configuration**")
    st.write({
        "HTTPS RPC endpoint": "Configured" if rpc_configured else "Missing",
        "Registry address": "Configured" if contract_configured else "Missing",
        "Expected chain ID": BASE_SEPOLIA_CHAIN_ID,
        "Private key": "Not used by this dashboard",
    })
with right:
    st.markdown("**Verification scope**")
    st.write([
        "Confirm RPC chain ID",
        "Confirm non-empty bytecode at registry address",
        "No transaction signing or broadcasting",
        "No source-bytecode equivalence or storage proof",
    ])

if st.button("↻ Verify read-only network connection", type="primary", disabled=not (rpc_configured and contract_configured)):
    try:
        result = verify_deployment(rpc_url, contract_address)
        st.session_state["base_sepolia_verification"] = result
        st.success("Base Sepolia endpoint and deployed bytecode verified.")
    except ChainVerificationError as exc:
        st.session_state["base_sepolia_verification"] = None
        st.error(f"Verification blocked: {exc}")

last_result = st.session_state.get("base_sepolia_verification")
if last_result:
    st.json(last_result)
elif not (rpc_configured and contract_configured):
    st.warning(
        "Live verification is not available until SENTINELFLOW_BASE_SEPOLIA_RPC_URL "
        "and SENTINELFLOW_AUDIT_REGISTRY_ADDRESS are configured in the hosting environment. "
        "Their values are never shown here."
    )
else:
    st.caption("Configuration is present. Run the read-only verification when ready.")

st.markdown("## On-chain root verification")
st.caption("Compare an opaque batch commitment with the root returned directly by the registry. This is a read-only operation.")
batch_id = st.text_input(
    "Opaque batch ID (32-byte hex)",
    placeholder="0x + 64 hexadecimal characters",
    help="Use the exact batch ID that was submitted to the registry. Never enter customer data.",
)
if st.button(
    "⌕ Compare local root with on-chain root",
    disabled=not (rpc_configured and contract_configured and chain_check["valid"] and bool(chain["entries"])),
):
    try:
        result = verify_onchain_root(
            rpc_url, contract_address, batch_id, "0x" + chain["chain_root"]
        )
        st.session_state["onchain_root_check"] = result
    except ChainVerificationError as exc:
        st.session_state["onchain_root_check"] = {"error": str(exc)}

root_check = st.session_state.get("onchain_root_check")
if root_check:
    if root_check.get("error"):
        st.error(f"Root comparison blocked: {root_check['error']}")
    else:
        r1, r2, r3 = st.columns(3)
        with r1:
            metric_card("Batch anchored", "YES" if root_check["anchored"] else "NO", "Contract view response")
        with r2:
            metric_card("Root comparison", "MATCH" if root_check["matches"] else "MISMATCH", "Exact bytes32 equality")
        with r3:
            metric_card("Verification mode", "READ ONLY", "No signing or transaction")
        st.write({
            "Batch ID": root_check["batch_id"],
            "Expected local root": root_check["expected_root"],
            "On-chain root": root_check["onchain_root"],
            "Network": root_check["network"],
            "Chain ID": root_check["chain_id"],
        })
        if root_check["matches"]:
            st.success("The on-chain root matches the current local audit chain root.")
        elif root_check["anchored"]:
            st.error("The batch is anchored, but its on-chain root does not match the current local chain.")
        else:
            st.warning("The registry does not report this batch as anchored.")

st.markdown("## Anchor transaction receipt")
st.caption("Inspect a submitted transaction without connecting a wallet or sending another transaction.")
tx_hash = st.text_input(
    "Anchor transaction hash",
    placeholder="0x + 64 hexadecimal characters",
)
minimum_confirmations = st.number_input(
    "Minimum confirmations",
    min_value=1,
    max_value=100,
    value=3,
    step=1,
)
if st.button(
    "✓ Verify transaction receipt",
    disabled=not (rpc_configured and contract_configured and bool(tx_hash.strip()) and bool(batch_id.strip()) and chain_check["valid"]),
):
    try:
        receipt_result = verify_anchor_transaction(
            rpc_url, contract_address, tx_hash, batch_id,
            "0x" + chain["chain_root"],
            minimum_confirmations=int(minimum_confirmations),
        )
        st.session_state["anchor_receipt_check"] = receipt_result
    except ChainVerificationError as exc:
        st.session_state["anchor_receipt_check"] = {"error": str(exc)}

receipt_result = st.session_state.get("anchor_receipt_check")
if receipt_result:
    if receipt_result.get("error"):
        st.error(f"Receipt verification failed: {receipt_result['error']}")
    else:
        if receipt_result["status"] == "confirmed":
            st.success("Transaction receipt, registry event, canonical block and confirmation threshold verified.")
        else:
            st.warning("Anchor event and canonical block verified, but the confirmation threshold has not yet been reached.")
        st.write({
            "Status": receipt_result["status"],
            "Transaction": receipt_result["transaction_hash"],
            "Block number": receipt_result["block_number"],
            "Confirmations": f"{receipt_result['confirmations']} / {receipt_result['required_confirmations']}",
            "Event verified": receipt_result["event_verified"],
            "Canonical block verified": receipt_result["canonical_block_verified"],
            "Contract storage matches": receipt_result["storage_matches"],
            "Batch ID": receipt_result["batch_id"],
            "Anchored root": receipt_result["anchored_root"],
        })

st.markdown("## Audit certificate")
st.caption("Issue a portable evidence summary only after the local chain and on-chain receipt have both been verified and the confirmation threshold is met.")
certificate_receipt = st.session_state.get("anchor_receipt_check")
if chain_check["valid"] and isinstance(certificate_receipt, dict) and certificate_receipt.get("verified") is True and certificate_receipt.get("status") == "confirmed":
    try:
        certificate = build_audit_certificate(chain, certificate_receipt)
        st.success("Certificate evidence is eligible for export.")
        cert_json, cert_pdf = st.columns(2)
        with cert_json:
            st.download_button(
                "↓ Download audit certificate (JSON)",
                data=certificate_json(certificate),
                file_name=f"sentinelflow-audit-certificate-{certificate['batch_id'][2:14]}.json",
                mime="application/json",
                key="download_audit_certificate_json",
            )
        with cert_pdf:
            st.download_button(
                "↓ Download audit certificate (PDF)",
                data=certificate_pdf(certificate),
                file_name=f"sentinelflow-audit-certificate-{certificate['batch_id'][2:14]}.pdf",
                mime="application/pdf",
                key="download_audit_certificate_pdf",
            )
        st.caption(f"Certificate fingerprint (SHA-256): {certificate['certificate_fingerprint_sha256']}")
    except (ValueError, KeyError, TypeError) as exc:
        st.error(f"Certificate generation blocked: {exc}")
else:
    st.info("Certificate export is locked until a valid local audit chain and a confirmed, verified on-chain receipt are available.")

st.markdown("## Independent RPC cross-check")
st.caption("A second read-only observation helps detect provider-specific errors. Different hostnames do not guarantee different infrastructure owners.")
st.write({
    "Independent RPC endpoints configured": len(rpc_urls),
    "Minimum required": 2,
    "Endpoint values": "Hidden",
})
if st.button(
    "⇄ Compare across independent RPC providers",
    disabled=not (len(rpc_urls) >= 2 and contract_configured and chain_check["valid"] and bool(chain["entries"]) and bool(batch_id.strip())),
):
    try:
        multi_result = verify_onchain_root_multi(
            rpc_urls, contract_address, batch_id, "0x" + chain["chain_root"]
        )
        st.session_state["multi_rpc_root_check"] = multi_result
    except ChainVerificationError as exc:
        st.session_state["multi_rpc_root_check"] = {"error": str(exc)}

multi_result = st.session_state.get("multi_rpc_root_check")
if multi_result:
    if multi_result.get("error"):
        st.error(f"Multi-provider check blocked: {multi_result['error']}")
    elif multi_result["status"] == "agreement":
        if multi_result.get("matches"):
            st.success(f"Independent providers agree: {multi_result['providers_responded']} RPC endpoints report the same anchored root, matching the local chain.")
        else:
            st.warning("Providers agree with each other, but the batch is not anchored or the agreed root does not match the current local chain.")
    elif multi_result["status"] == "provider_disagreement":
        st.error("RPC providers disagree. This result is NOT verified; investigate provider health and chain consistency.")
    else:
        st.error("At least one RPC provider failed. Consensus was not established.")
    st.write({
        "Status": multi_result["status"],
        "Consensus": multi_result["consensus"],
        "Providers configured": multi_result["providers_configured"],
        "Providers responded": multi_result["providers_responded"],
        "Observations": multi_result["observations"],
    })
elif len(rpc_urls) < 2:
    st.info("Configure SENTINELFLOW_BASE_SEPOLIA_RPC_URLS with at least two comma-separated HTTPS RPC endpoints to enable this cross-check.")

st.markdown("## Anchor lifecycle")
st.markdown(
    """
    1. **Finalize:** a human-approved operational batch is closed.
    2. **Commit:** SentinelFlow calculates a privacy-minimized SHA-256 chain root.
    3. **Anchor:** a separately approved signer submits the root to the registry.
    4. **Verify:** independent readers compare the on-chain commitment with the retained off-chain evidence.
    """
)
st.caption(
    "Current implementation: local chain generation and read-only deployment preflight. "
    "No contract deployment, wallet, live anchor transaction, or real on-chain receipt is configured. "
    "A single RPC response is not multi-provider consensus."
)
