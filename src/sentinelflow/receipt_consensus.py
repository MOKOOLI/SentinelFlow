"""Live multi-provider, read-only re-verification of audit certificates."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .chain_verifier import ChainVerificationError
from .receipt_verifier import verify_anchor_transaction


def verify_certificate_live(
    rpc_urls: list[str],
    certificate: dict[str, Any],
    *,
    minimum_confirmations: int | None = None,
) -> dict[str, Any]:
    """Re-check receipt evidence with two distinct RPC hosts; fail closed."""
    if not isinstance(rpc_urls, list) or len(rpc_urls) < 2:
        raise ChainVerificationError("At least two independent RPC endpoints are required.")
    hosts: list[str] = []
    for endpoint in rpc_urls:
        if not isinstance(endpoint, str):
            raise ChainVerificationError("RPC endpoint configuration is invalid.")
        host = (urlsplit(endpoint).hostname or "").lower()
        if not host or host in hosts:
            raise ChainVerificationError("RPC endpoints must use distinct hostnames.")
        hosts.append(host)

    required = minimum_confirmations
    if required is None:
        required = certificate.get("required_confirmations")
    if type(required) is not int or required < 1:
        raise ChainVerificationError("Certificate confirmation threshold is invalid.")

    observations: list[dict[str, Any]] = []
    failures = 0
    for endpoint in rpc_urls:
        try:
            result = verify_anchor_transaction(
                endpoint,
                certificate["contract_address"],
                certificate["transaction_hash"],
                certificate["batch_id"],
                certificate["audit_root"],
                minimum_confirmations=required,
            )
            observations.append({
                "network": result["network"],
                "chain_id": result["chain_id"],
                "transaction_hash": result["transaction_hash"],
                "contract_address": result["contract_address"],
                "batch_id": result["batch_id"],
                "anchored_root": result["anchored_root"],
                "block_number": result["block_number"],
                "block_hash": result["block_hash"],
                "confirmations": result["confirmations"],
                "required_confirmations": result["required_confirmations"],
                "status": result["status"],
                "event_verified": result["event_verified"],
                "canonical_block_verified": result["canonical_block_verified"],
                "storage_matches": result["storage_matches"],
            })
        except (ChainVerificationError, KeyError, TypeError, ValueError):
            failures += 1

    if failures or len(observations) != len(rpc_urls):
        return {
            "verified": False,
            "status": "provider_failure",
            "providers_configured": len(rpc_urls),
            "providers_responded": len(observations),
            "providers_failed": failures,
            "observations": observations,
            "mode": "read_only_multi_rpc",
            "limitation": "At least one provider could not independently verify the receipt.",
        }

    evidence_keys = (
        "network", "chain_id", "transaction_hash", "contract_address",
        "batch_id", "anchored_root", "block_number", "block_hash",
        "event_verified", "canonical_block_verified", "storage_matches",
    )
    fingerprints = {
        tuple(item[key] for key in evidence_keys)
        for item in observations
    }
    agreement = len(fingerprints) == 1
    confirmed = all(item["status"] == "confirmed" for item in observations)
    verified = agreement and confirmed
    return {
        "verified": verified,
        "status": "confirmed_agreement" if verified else (
            "provider_disagreement" if not agreement else "pending_confirmations"
        ),
        "providers_configured": len(rpc_urls),
        "providers_responded": len(observations),
        "providers_failed": 0,
        "observations": observations,
        "mode": "read_only_multi_rpc",
        "limitation": (
            "Independent RPC agreement is corroborating evidence, not a cryptographic "
            "inclusion proof or an absolute finality guarantee."
        ),
    }
