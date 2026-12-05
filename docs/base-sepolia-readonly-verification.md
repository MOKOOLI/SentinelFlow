# Base Sepolia read-only deployment verification

SentinelFlow now includes a small JSON-RPC verifier for checking a deployed
AuditRootRegistry address. It is intentionally **read-only**.

## Checks performed

1. Require an HTTPS JSON-RPC endpoint and a syntactically valid EVM address.
2. Call `eth_chainId` and fail closed unless the endpoint reports Base Sepolia
   (chain ID `84532`).
3. Call `eth_getCode` and require non-empty contract bytecode.
4. Return only network, chain ID, address, bytecode length, and read-only mode.

This confirms that bytecode exists at the address on the selected RPC endpoint.
It does **not** prove that the bytecode matches the reviewed source, verify
constructor state, inspect anchored roots, or provide independent multi-provider
consensus. Those checks remain separate release gates.

## Configuration

Set these runtime variables in the deployment environment:

- `SENTINELFLOW_BASE_SEPOLIA_RPC_URL`: HTTPS JSON-RPC endpoint.
- `SENTINELFLOW_AUDIT_REGISTRY_ADDRESS`: deployed registry address.

Never add wallet private keys to this verifier. It does not sign, submit, or
broadcast transactions. Do not place customer data, event payloads, names, or
message contents on-chain.

## Current rollout status

The Solidity registry and Foundry tests exist in the preceding PR. This PR adds
only the read-only post-deployment check. No contract is deployed by this change,
and no live RPC endpoint or wallet is configured. Testnet deployment still
requires dependency review, a separately approved deployment procedure, and
verification against the reviewed artifact.
