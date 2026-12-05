import json

import pytest

from sentinelflow.certificate import build_audit_certificate, certificate_json, certificate_pdf
from sentinelflow.integrity import build_hash_chain


def _evidence():
    chain = build_hash_chain([{
        "occurred_at_utc": "2026-12-05T12:00:00Z",
        "event_type": "human_review.approved",
        "ticket_ref": "synthetic-ticket-001",
    }])
    receipt = {
        "verified": True, "status": "confirmed",
        "network": "Base Sepolia", "chain_id": 84532,
        "contract_address": "0x" + "11" * 20,
        "batch_id": "0x" + "22" * 32,
        "anchored_root": "0x" + chain["chain_root"],
        "transaction_hash": "0x" + "33" * 32,
        "block_number": 12345, "block_hash": "0x" + "44" * 32,
        "confirmations": 5, "required_confirmations": 3,
        "event_verified": True, "canonical_block_verified": True,
        "storage_matches": True,
    }
    return chain, receipt


def test_certificate_contains_minimal_verified_evidence():
    chain, receipt = _evidence()
    certificate = build_audit_certificate(chain, receipt, issued_at_utc="2026-12-05T12:30:00Z")
    assert certificate["audit_root"] == "0x" + chain["chain_root"]
    assert certificate["checks"]["confirmation_threshold"] is True
    assert len(certificate["certificate_fingerprint_sha256"]) == 64
    assert "synthetic-ticket-001" not in json.dumps(certificate)


def test_certificate_rejects_pending_receipt():
    chain, receipt = _evidence()
    receipt["status"] = "pending_confirmations"
    with pytest.raises(ValueError, match="confirmed"):
        build_audit_certificate(chain, receipt)


def test_certificate_rejects_root_mismatch():
    chain, receipt = _evidence()
    receipt["anchored_root"] = "0x" + "ff" * 32
    with pytest.raises(ValueError, match="does not match"):
        build_audit_certificate(chain, receipt)


def test_certificate_exports_json_and_pdf():
    chain, receipt = _evidence()
    certificate = build_audit_certificate(chain, receipt, issued_at_utc="2026-12-05T12:30:00Z")
    payload = certificate_json(certificate)
    assert b"certificate_fingerprint_sha256" in payload
    pdf = certificate_pdf(certificate)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 500
