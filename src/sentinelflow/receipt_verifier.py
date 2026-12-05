"""Read-only verification of AnchorRootRegistry transaction receipts."""
from __future__ import annotations

import re
from typing import Any

from .anchor_reader import keccak256
from .chain_verifier import (
    BASE_SEPOLIA_CHAIN_ID,
    ChainVerificationError,
    _rpc_call,
    _validate_config,
)


def _hex_quantity(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value):
        raise ChainVerificationError(f"RPC returned an invalid {label}.")
    return int(value, 16)


def _word(value: str, label: str) -> str:
    raw = value[2:] if isinstance(value, str) and value.startswith("0x") else ""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        raise ChainVerificationError(f"{label} must be a 32-byte hex value.")
    return "0x" + raw.lower()


def verify_anchor_transaction(
    rpc_url: str,
    contract_address: str,
    transaction_hash: str,
    batch_id: str,
    expected_root: str,
    *,
    minimum_confirmations: int = 3,
) -> dict[str, Any]:
    """Verify transaction success, registry event, stored commitment and canonical block."""
    _validate_config(rpc_url, contract_address)
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction_hash or ""):
        raise ChainVerificationError("Transaction hash is invalid.")
    if not isinstance(minimum_confirmations, int) or minimum_confirmations < 1:
        raise ChainVerificationError("Minimum confirmations must be a positive integer.")
    batch = _word(batch_id, "Batch ID")
    root = _word(expected_root, "Expected root")

    chain_id = _hex_quantity(_rpc_call(rpc_url, "eth_chainId", []), "chain ID")
    if chain_id != BASE_SEPOLIA_CHAIN_ID:
        raise ChainVerificationError("Connected RPC is not Base Sepolia.")

    receipt = _rpc_call(rpc_url, "eth_getTransactionReceipt", [transaction_hash])
    if not isinstance(receipt, dict):
        raise ChainVerificationError("Transaction receipt was not found or is malformed.")
    if str(receipt.get("transactionHash", "")).lower() != transaction_hash.lower():
        raise ChainVerificationError("Receipt transaction hash does not match the requested hash.")
    if _hex_quantity(receipt.get("status"), "transaction status") != 1:
        raise ChainVerificationError("Anchor transaction did not succeed.")

    block_number = _hex_quantity(receipt.get("blockNumber"), "receipt block number")
    receipt_block_hash = receipt.get("blockHash")
    if not isinstance(receipt_block_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", receipt_block_hash):
        raise ChainVerificationError("Receipt block hash is malformed.")

    canonical_block = _rpc_call(rpc_url, "eth_getBlockByNumber", [hex(block_number), False])
    if not isinstance(canonical_block, dict):
        raise ChainVerificationError("Canonical receipt block could not be read.")
    if str(canonical_block.get("hash", "")).lower() != receipt_block_hash.lower():
        raise ChainVerificationError("Receipt block is no longer canonical (possible reorganization).")

    event_signature = "AuditRootAnchored(bytes32,bytes32,address,uint256)"
    topic0 = "0x" + keccak256(event_signature.encode("ascii")).hex()
    matching_logs = []
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        raise ChainVerificationError("Receipt logs are malformed.")
    for log in logs:
        if not isinstance(log, dict):
            continue
        topics = log.get("topics")
        if (
            str(log.get("address", "")).lower() == contract_address.lower()
            and isinstance(topics, list)
            and len(topics) == 4
            and str(topics[0]).lower() == topic0.lower()
            and str(topics[1]).lower() == batch.lower()
            and str(topics[2]).lower() == root.lower()
        ):
            matching_logs.append(log)
    if len(matching_logs) != 1:
        raise ChainVerificationError("Expected exactly one matching AuditRootAnchored event.")

    latest_block = _hex_quantity(_rpc_call(rpc_url, "eth_blockNumber", []), "latest block number")
    if latest_block < block_number:
        raise ChainVerificationError("Latest block is behind the receipt block.")
    confirmations = latest_block - block_number + 1

    # Cross-check the contract's current write-once storage against the event.
    from .anchor_reader import function_selector
    call_data = "0x" + function_selector("getRoot(bytes32)") + batch[2:]
    stored_root = _rpc_call(
        rpc_url, "eth_call",
        [{"to": contract_address, "data": call_data}, "latest"],
    )
    stored_root = _word(stored_root, "stored contract root")
    if stored_root != root:
        raise ChainVerificationError("Current contract storage does not match the anchored event root.")

    return {
        "verified": True,
        "status": "confirmed" if confirmations >= minimum_confirmations else "pending_confirmations",
        "network": "Base Sepolia",
        "chain_id": chain_id,
        "transaction_hash": transaction_hash.lower(),
        "contract_address": contract_address.lower(),
        "batch_id": batch,
        "anchored_root": root,
        "block_number": block_number,
        "block_hash": receipt_block_hash.lower(),
        "latest_block": latest_block,
        "confirmations": confirmations,
        "required_confirmations": minimum_confirmations,
        "event_verified": True,
        "canonical_block_verified": True,
        "storage_matches": True,
        "mode": "read_only",
    }
