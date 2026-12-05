"""Read-only JSON-RPC checks for the SentinelFlow audit registry.

This module never signs or broadcasts transactions and never accepts private keys.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

BASE_SEPOLIA_CHAIN_ID = 84532
_MAX_RESPONSE_BYTES = 64 * 1024
_ADDRESS = re.compile(r"^0x[a-fA-F0-9]{40}$")


class ChainVerificationError(RuntimeError):
    """Raised when a read-only chain check cannot be completed safely."""


def _validate_config(rpc_url: str, contract_address: str) -> None:
    parsed = urlsplit(rpc_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ChainVerificationError("RPC endpoint must be a valid HTTPS URL.")
    if not _ADDRESS.fullmatch(contract_address):
        raise ChainVerificationError("Contract address is invalid.")


def _rpc_call(rpc_url: str, method: str, params: list[Any]) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    request = Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=8) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except (OSError, URLError, TimeoutError) as exc:
        raise ChainVerificationError("RPC request failed.") from exc
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ChainVerificationError("RPC response exceeded the size limit.")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ChainVerificationError("RPC returned an invalid response.") from exc
    if not isinstance(body, dict) or body.get("id") != 1 or body.get("error"):
        raise ChainVerificationError("RPC returned an unsuccessful response.")
    if "result" not in body:
        raise ChainVerificationError("RPC response did not contain a result.")
    return body["result"]


def verify_deployment(rpc_url: str, contract_address: str) -> dict[str, Any]:
    """Check expected chain ID and non-empty contract bytecode; read-only only."""
    _validate_config(rpc_url, contract_address)
    chain_id_hex = _rpc_call(rpc_url, "eth_chainId", [])
    if not isinstance(chain_id_hex, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", chain_id_hex):
        raise ChainVerificationError("RPC returned an invalid chain ID.")
    chain_id = int(chain_id_hex, 16)
    if chain_id != BASE_SEPOLIA_CHAIN_ID:
        raise ChainVerificationError("Connected RPC is not Base Sepolia.")
    code = _rpc_call(rpc_url, "eth_getCode", [contract_address, "latest"])
    if not isinstance(code, str) or not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", code):
        raise ChainVerificationError("No deployed contract bytecode was found.")
    return {
        "verified": True,
        "network": "Base Sepolia",
        "chain_id": chain_id,
        "contract_address": contract_address,
        "bytecode_bytes": (len(code) - 2) // 2,
        "mode": "read_only",
    }
