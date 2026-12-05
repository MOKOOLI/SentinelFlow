import hashlib
import json

import pytest

from sentinelflow.certificate_verifier import verify_certificate_payload


def _certificate():
    payload = {
        "certificate_schema": "sentinelflow.audit-certificate.v1",
        "issued_at_utc": "2026-12-05T12:30:00+00:00",
        "network": "Base Sepolia",
        "chain_id": 84532,
        "contract_address": "0x" + "11" * 20,
        "batch_id": "0x" + "22" * 32,
        "audit_algorithm": "SHA-256",
        "audit_entry_count": 3,
        "audit_root": "0x" + "33" * 32,
        "transaction_hash": "0x" + "44" * 32,
        "block_number": 123,
        "block_hash": "0x" + "55" * 32,
        "confirmations": 5,
        "required_confirmations": 3,
        "checks": {
            "local_hash_chain": True,
            "transaction_success": True,
            "registry_event": True,
            "canonical_block": True,
            "contract_storage_match": True,
            "confirmation_threshold": True,
        },
        "privacy_scope": "opaque identifiers and commitments only",
        "verification_scope": "single-RPC read-only verification",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    payload["certificate_fingerprint_sha256"] = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    return payload


def test_valid_certificate_fingerprint():
    result = verify_certificate_payload(json.dumps(_certificate()).encode())
    assert result["valid"] is True
    assert result["verification_mode"] == "offline_fingerprint_and_schema"


def test_tampered_certificate_is_rejected():
    payload = _certificate()
    payload["audit_root"] = "0x" + "66" * 32
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        verify_certificate_payload(json.dumps(payload).encode())


def test_failed_check_is_rejected():
    payload = _certificate()
    payload["checks"]["registry_event"] = False
    canonical = {k: v for k, v in payload.items() if k != "certificate_fingerprint_sha256"}
    payload["certificate_fingerprint_sha256"] = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()
    with pytest.raises(ValueError, match="unsuccessful"):
        verify_certificate_payload(json.dumps(payload).encode())


def test_oversized_file_is_rejected():
    with pytest.raises(ValueError, match="64 KiB"):
        verify_certificate_payload(b" " * (64 * 1024 + 1))
