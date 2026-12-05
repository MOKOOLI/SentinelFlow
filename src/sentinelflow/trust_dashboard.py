"""Read-only RPC health checks for the enterprise trust dashboard."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .chain_verifier import BASE_SEPOLIA_CHAIN_ID, ChainVerificationError, _rpc_call


def inspect_rpc_provider(rpc_url: str) -> dict[str, Any]:
    """Return safe provider health metadata; never return the endpoint URL."""
    parsed = urlsplit(rpc_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ChainVerificationError("RPC endpoint must be a valid HTTPS URL.")
    chain_hex = _rpc_call(rpc_url, "eth_chainId", [])
    block_hex = _rpc_call(rpc_url, "eth_blockNumber", [])
    if not isinstance(chain_hex, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", chain_hex):
        raise ChainVerificationError("RPC returned an invalid chain ID.")
    if not isinstance(block_hex, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", block_hex):
        raise ChainVerificationError("RPC returned an invalid block number.")
    chain_id = int(chain_hex, 16)
    return {
        "healthy": chain_id == BASE_SEPOLIA_CHAIN_ID,
        "network": "Base Sepolia" if chain_id == BASE_SEPOLIA_CHAIN_ID else "Unexpected network",
        "chain_id": chain_id,
        "latest_block": int(block_hex, 16),
        "mode": "read_only",
    }


def summarize_provider_health(observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize provider health and block-height divergence without endpoint data."""
    if not observations:
        return {
            "status": "not_configured",
            "providers_total": 0,
            "providers_healthy": 0,
            "block_spread": None,
        }
    healthy = sum(item.get("healthy") is True for item in observations)
    heights = [
        item["latest_block"]
        for item in observations
        if type(item.get("latest_block")) is int
    ]
    spread = max(heights) - min(heights) if len(heights) >= 2 else None
    if healthy != len(observations):
        status = "provider_unhealthy"
    elif len(observations) < 2:
        status = "single_provider"
    elif spread is not None and spread > 5:
        status = "block_height_divergence"
    else:
        status = "healthy"
    return {
        "status": status,
        "providers_total": len(observations),
        "providers_healthy": healthy,
        "block_spread": spread,
    }
