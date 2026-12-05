from __future__ import annotations

import json
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.certificate_verifier import (  # noqa: E402
    MAX_CERTIFICATE_BYTES,
    verify_certificate_payload,
)

st.set_page_config(
    page_title="Certificate Verification | SentinelFlow",
    page_icon="◈",
    layout="wide",
)

st.markdown(
    """
    <style>
    .stApp { background: radial-gradient(ellipse at 12% 0%, #173247 0%, #0a1421 48%, #08111c 100%); }
    h1,h2,h3 { letter-spacing:-.03em; }
    .verify-panel { background:linear-gradient(145deg,#142438,#101c2b);
      border:1px solid #29445a; border-radius:16px; padding:22px; }
    .muted { color:#91a7bc; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown("# ◈ Certificate Verification")
st.caption("Independent offline integrity check for SentinelFlow audit certificate files")
st.markdown(
    """
    <div class="verify-panel">
      <div style="color:#67dcca;font-size:11px;font-weight:700;letter-spacing:.14em">TRUST &amp; TRANSPARENCY</div>
      <h3 style="color:#f3f8fc;margin:8px 0">Verify a certificate file</h3>
      <p class="muted">Upload the JSON certificate to check its supported schema, evidence fields,
      confirmation threshold and embedded SHA-256 fingerprint.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

uploaded = st.file_uploader(
    "Audit certificate (JSON)",
    type=["json"],
    accept_multiple_files=False,
    help="Maximum file size: 64 KiB. Verification runs locally in this app session.",
)

if uploaded is None:
    st.info("Upload a SentinelFlow JSON certificate to begin.")
else:
    raw = uploaded.getvalue()
    if len(raw) > MAX_CERTIFICATE_BYTES:
        st.error("File exceeds the 64 KiB safety limit.")
    else:
        try:
            result = verify_certificate_payload(raw)
            st.success("Certificate fingerprint and supported evidence schema are valid.")
            left, right, third = st.columns(3)
            left.metric("Network", result["network"])
            right.metric("Confirmations", f'{result["confirmations"]} / {result["required_confirmations"]}')
            third.metric("Chain ID", result["chain_id"])
            st.markdown("### Verified evidence")
            st.code(
                json.dumps(
                    {
                        "batch_id": result["batch_id"],
                        "audit_root": result["audit_root"],
                        "transaction_hash": result["transaction_hash"],
                        "certificate_fingerprint_sha256": result["certificate_fingerprint_sha256"],
                        "issued_at_utc": result["issued_at_utc"],
                    },
                    indent=2,
                ),
                language="json",
            )
            st.markdown("### Verification scope")
            st.warning(result["limitation"])
            st.caption(
                "This is an offline file-integrity check. It does not contact an RPC provider, "
                "independently re-check the live blockchain, authenticate the issuer, or establish "
                "current finality. The embedded fingerprint is not a digital signature."
            )
        except (ValueError, TypeError, KeyError) as exc:
            st.error(f"Certificate could not be verified: {exc}")
