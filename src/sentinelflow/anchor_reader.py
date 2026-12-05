"""Read-only verification of an audit batch against AuditRootRegistry."""
from __future__ import annotations

import re
from typing import Any

from .chain_verifier import (
    BASE_SEPOLIA_CHAIN_ID,
    ChainVerificationError,
    _rpc_call,
    _validate_config,
)

_MASK = (1 << 64) - 1
_ROT = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)
_RC = (
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008,
)


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & _MASK


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (legacy padding), not standardized SHA3-256."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(b"\x00" * ((rate - len(padded) % rate) % rate))
    padded[-1] ^= 0x80
    state = [0] * 25

    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:(lane + 1) * 8], "little")

        for rc in _RC:
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            for y in range(5):
                for x in range(5):
                    state[x + 5 * y] ^= d[x]

            b = [0] * 25
            for y in range(5):
                for x in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], _ROT[x + 5 * y])

            for y in range(5):
                for x in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
            state[0] ^= rc

    return b"".join(lane.to_bytes(8, "little") for lane in state)[:32]


def function_selector(signature: str) -> str:
    return keccak256(signature.encode("ascii"))[:4].hex()


def _bytes32(value: str, label: str) -> str:
    normalized = value[2:] if value.startswith("0x") else value
    if not re.fullmatch(r"[0-9a-fA-F]{64}", normalized):
        raise ChainVerificationError(f"{label} must be a 32-byte hex value.")
    return "0x" + normalized.lower()


def verify_onchain_root(
    rpc_url: str,
    contract_address: str,
    batch_id: str,
    expected_root: str,
) -> dict[str, Any]:
    """Read anchored(batchId) and getRoot(batchId), then compare with local root."""
    _validate_config(rpc_url, contract_address)
    batch = _bytes32(batch_id, "Batch ID")
    expected = _bytes32(expected_root, "Expected root")

    chain_id_hex = _rpc_call(rpc_url, "eth_chainId", [])
    if not isinstance(chain_id_hex, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", chain_id_hex):
        raise ChainVerificationError("RPC returned an invalid chain ID.")
    chain_id = int(chain_id_hex, 16)
    if chain_id != BASE_SEPOLIA_CHAIN_ID:
        raise ChainVerificationError("Connected RPC is not Base Sepolia.")

    def read_call(signature: str) -> str:
        data = "0x" + function_selector(signature) + batch[2:]
        result = _rpc_call(
            rpc_url, "eth_call",
            [{"to": contract_address, "data": data}, "latest"],
        )
        if not isinstance(result, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", result):
            raise ChainVerificationError("Contract returned malformed read data.")
        return result.lower()

    anchored_word = read_call("anchored(bytes32)")
    root_word = read_call("getRoot(bytes32)")
    anchored_value = int(anchored_word, 16)
    if anchored_value not in (0, 1):
        raise ChainVerificationError("Contract returned an invalid anchored flag.")
    is_anchored = anchored_value == 1
    onchain_root = "0x" + root_word[2:].lower()

    if is_anchored != (int(onchain_root, 16) != 0):
        raise ChainVerificationError("Contract anchor flag and stored root are inconsistent.")

    return {
        "network": "Base Sepolia",
        "chain_id": chain_id,
        "batch_id": batch,
        "anchored": is_anchored,
        "expected_root": expected,
        "onchain_root": onchain_root,
        "matches": is_anchored and onchain_root == expected,
        "mode": "read_only",
    }


def verify_onchain_root_multi(
    rpc_urls: list[str],
    contract_address: str,
    batch_id: str,
    expected_root: str,
) -> dict[str, Any]:
    """Compare independent RPC observations; require two distinct hosts."""
    from urllib.parse import urlsplit

    if not isinstance(rpc_urls, list) or len(rpc_urls) < 2:
        raise ChainVerificationError("At least two independent RPC endpoints are required.")
    hosts: list[str] = []
    for endpoint in rpc_urls:
        _validate_config(endpoint, contract_address)
        host = (urlsplit(endpoint).hostname or "").lower()
        if not host or host in hosts:
            raise ChainVerificationError("RPC endpoints must use distinct hostnames.")
        hosts.append(host)

    observations: list[dict[str, Any]] = []
    failures: list[str] = []
    for endpoint in rpc_urls:
        try:
            observation = verify_onchain_root(
                endpoint, contract_address, batch_id, expected_root
            )
            observations.append({
                "network": observation["network"],
                "chain_id": observation["chain_id"],
                "anchored": observation["anchored"],
                "onchain_root": observation["onchain_root"],
                "matches": observation["matches"],
            })
        except ChainVerificationError as exc:
            failures.append(str(exc))

    if failures:
        return {
            "consensus": False,
            "status": "provider_failure",
            "providers_configured": len(rpc_urls),
            "providers_responded": len(observations),
            "observations": observations,
            "failures": failures,
            "mode": "read_only_multi_rpc",
        }

    fingerprints = {
        (item["network"], item["chain_id"], item["anchored"], item["onchain_root"])
        for item in observations
    }
    agreed = len(fingerprints) == 1
    return {
        "consensus": agreed,
        "status": "agreement" if agreed else "provider_disagreement",
        "providers_configured": len(rpc_urls),
        "providers_responded": len(observations),
        "observations": observations,
        "matches": agreed and observations[0]["matches"],
        "mode": "read_only_multi_rpc",
    }
