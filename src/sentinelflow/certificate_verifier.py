"""Offline integrity checks for SentinelFlow audit certificate JSON files."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

MAX_CERTIFICATE_BYTES = 64 * 1024
_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")


def verify_certificate_payload(raw: bytes) -> dict[str, Any]:
    """Verify certificate structure and its self-fingerprint without network access."""
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_CERTIFICATE_BYTES:
        raise ValueError("Certificate file is empty or exceeds the 64 KiB limit.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Certificate must be valid UTF-8 JSON.") from exc
    if not isinstance(payload, dict):
        raise ValueError("Certificate root must be a JSON object.")

    expected_keys = {
        "certificate_schema", "issued_at_utc", "network", "chain_id",
        "contract_address", "batch_id", "audit_algorithm", "audit_entry_count",
        "audit_root", "transaction_hash", "block_number", "block_hash",
        "confirmations", "required_confirmations", "checks", "privacy_scope",
        "verification_scope", "certificate_fingerprint_sha256",
    }
    if set(payload) != expected_keys:
        raise ValueError("Certificate fields do not match the supported schema.")
    if payload.get("certificate_schema") != "sentinelflow.audit-certificate.v1":
        raise ValueError("Unsupported certificate schema.")
    if payload.get("audit_algorithm") != "SHA-256":
        raise ValueError("Unsupported audit hash algorithm.")
    if payload.get("chain_id") != 84532 or payload.get("network") != "Base Sepolia":
        raise ValueError("Unsupported network identifier.")
    if not _ADDRESS_RE.fullmatch(str(payload.get("contract_address", ""))):
        raise ValueError("Invalid registry contract address.")
    for key in ("batch_id", "audit_root", "transaction_hash", "block_hash"):
        if not _HASH_RE.fullmatch(str(payload.get(key, ""))):
            raise ValueError(f"Invalid {key} format.")
    for key in ("audit_entry_count", "block_number", "confirmations", "required_confirmations"):
        if type(payload.get(key)) is not int or payload[key] < 0:
            raise ValueError(f"Invalid numeric field: {key}.")
    if payload["audit_entry_count"] < 1 or payload["block_number"] < 1:
        raise ValueError("Entry count and block number must be positive.")
    if payload["required_confirmations"] < 1 or payload["confirmations"] < payload["required_confirmations"]:
        raise ValueError("Confirmation threshold is not satisfied.")
    checks = payload.get("checks")
    required_checks = {
        "local_hash_chain", "transaction_success", "registry_event",
        "canonical_block", "contract_storage_match", "confirmation_threshold",
    }
    if not isinstance(checks, dict) or set(checks) != required_checks or any(v is not True for v in checks.values()):
        raise ValueError("Certificate contains incomplete or unsuccessful verification checks.")

    fingerprint = payload.get("certificate_fingerprint_sha256")
    if not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
        raise ValueError("Invalid certificate fingerprint format.")
    evidence = {k: v for k, v in payload.items() if k != "certificate_fingerprint_sha256"}
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    actual = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    if not hmac.compare_digest(actual, fingerprint):
        raise ValueError("Certificate fingerprint mismatch; the file may have been modified.")

    return {
        "valid": True,
        "certificate_fingerprint_sha256": actual,
        "batch_id": payload["batch_id"],
        "audit_root": payload["audit_root"],
        "transaction_hash": payload["transaction_hash"],
        "network": payload["network"],
        "chain_id": payload["chain_id"],
        "confirmations": payload["confirmations"],
        "required_confirmations": payload["required_confirmations"],
        "issued_at_utc": payload["issued_at_utc"],
        "verification_mode": "offline_fingerprint_and_schema",
        "limitation": "This offline check detects file modification relative to the embedded fingerprint. It does not independently query a blockchain, prove who issued the file, or establish current chain finality.",
    }
