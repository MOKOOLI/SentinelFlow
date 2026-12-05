"""Provider-neutral, privacy-minimizing blockchain anchor preparation.

This module prepares commitments and validates adapter receipts. It does not
connect to an RPC endpoint, sign transactions, hold keys, or submit transactions.
Only a verified chain root and opaque batch ID are exposed to an anchoring provider.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Set
from typing import Any

from sentinelflow.integrity import verify_hash_chain

_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_BATCH_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_TX_HASH = re.compile(r"^0x[0-9a-fA-F]{64}$")


def _canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def build_anchor_commitment(
    chain: Mapping[str, Any], *, batch_id: str
) -> dict[str, Any]:
    """Build the minimal payload an external anchor adapter may submit.

    Raw events, ticket references, names, notes, and drafts are never returned.
    The caller must provide a stable, opaque batch ID with no customer data.
    """
    verification = verify_hash_chain(chain)
    if not verification["valid"]:
        raise ValueError("Cannot anchor an invalid audit chain.")
    root = str(chain.get("chain_root", ""))
    if not _HEX_256.fullmatch(root):
        raise ValueError("Audit chain root must be a SHA-256 hex digest.")
    if not isinstance(batch_id, str) or not _BATCH_ID.fullmatch(batch_id):
        raise ValueError("Batch ID must be 1-64 safe, non-personal characters.")

    payload = {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "batch_id": batch_id,
        "chain_root": root,
    }
    return {
        **payload,
        "commitment_hash": hashlib.sha256(
            _canonical_json(payload).encode("ascii")
        ).hexdigest(),
        "payload_scope": "chain_root_and_opaque_batch_id_only",
        "status": "prepared_not_submitted",
    }


def validate_anchor_receipt(
    commitment: Mapping[str, Any],
    receipt: Mapping[str, Any],
    *,
    allowed_chain_ids: Set[int],
    minimum_confirmations: int = 1,
) -> dict[str, Any]:
    """Validate the shape and policy of a provider receipt.

    This is not an RPC proof. A production adapter must independently fetch the
    transaction and contract/event data from a trusted RPC before accepting it.
    """
    if not isinstance(minimum_confirmations, int) or minimum_confirmations < 1:
        raise ValueError("Minimum confirmations must be a positive integer.")
    try:
        chain_id = int(receipt["chain_id"])
        tx_hash = str(receipt["transaction_hash"])
        block_number = int(receipt["block_number"])
        confirmations = int(receipt["confirmations"])
        anchored_root = str(receipt["anchored_root"])
        status = str(receipt["status"]).lower()
    except (KeyError, TypeError, ValueError):
        return {"valid": False, "status": "invalid", "reason": "malformed_receipt"}

    if chain_id not in allowed_chain_ids:
        return {"valid": False, "status": "invalid", "reason": "unapproved_chain"}
    if not _TX_HASH.fullmatch(tx_hash):
        return {"valid": False, "status": "invalid", "reason": "invalid_transaction_hash"}
    if block_number < 1 or confirmations < 0:
        return {"valid": False, "status": "invalid", "reason": "invalid_block_metadata"}
    if anchored_root != commitment.get("chain_root"):
        return {"valid": False, "status": "invalid", "reason": "root_mismatch"}
    if status not in {"pending", "confirmed"}:
        return {"valid": False, "status": "invalid", "reason": "unsupported_status"}
    if status == "confirmed" and confirmations < minimum_confirmations:
        return {
            "valid": True,
            "status": "pending_confirmations",
            "reason": "confirmation_threshold_not_met",
            "confirmations": confirmations,
            "required_confirmations": minimum_confirmations,
        }
    return {
        "valid": True,
        "status": "confirmed" if status == "confirmed" else "pending",
        "reason": "receipt_policy_validated",
        "chain_id": chain_id,
        "transaction_hash": tx_hash,
        "block_number": block_number,
        "confirmations": confirmations,
    }
