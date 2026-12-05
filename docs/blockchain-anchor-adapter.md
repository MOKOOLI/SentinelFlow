# Blockchain anchor adapter boundary

## Current capability

SentinelFlow can now prepare a provider-neutral anchor commitment from a locally verified SHA-256 audit chain and validate the shape/policy of a provider receipt.

This is **not a live blockchain integration**. No RPC client, wallet, signer, smart contract, key, gas payment, or transaction submission is included.

## Data boundary

The commitment contains only:

- schema version and hash algorithm;
- an opaque, non-personal batch ID;
- the verified 32-byte audit chain root;
- a SHA-256 commitment digest.

It does not contain chain entries, ticket references, customer content, names, notes, drafts, or arbitrary event payloads. Batch IDs must be opaque and must not contain customer identifiers or personal data.

## Receipt policy

The receipt validator checks:

- chain ID is explicitly allowlisted by the caller;
- transaction hash has the expected format;
- block number and confirmation count are valid;
- the anchored root equals the prepared commitment root;
- confirmation threshold is met before reporting confirmed.

A structurally valid receipt is not cryptographic proof that a transaction exists. A production adapter must independently query a trusted RPC, verify the expected contract address and event signature, decode the emitted root and batch ID, verify the transaction receipt, and apply a finality policy. Reorganizations and RPC trust must be considered.

## Production integration gates

Before enabling a network adapter:

1. Select one chain and explicitly pin its chain ID and contract address.
2. Review and deploy a minimal append-only anchor contract.
3. Use a managed signer with narrowly scoped permissions; never store private keys in source code, Streamlit state, browser code, or logs.
4. Add per-environment transaction allowlists, rate limits, gas/spend limits, and operator approval.
5. Persist transaction lifecycle metadata off-chain, with idempotency and retry handling.
6. Verify transactions independently and wait for a documented confirmation/finality threshold.
7. Conduct security, privacy, and legal review before handling real customer workloads.

## Tests

Run:

`PYTHONPATH=src pytest -q tests/test_integrity.py tests/test_anchoring.py`

Tests cover commitment privacy, invalid-chain rejection, batch ID validation, allowlisted chain IDs, root matching, receipt shape, and confirmation thresholds. They do not simulate a real network or prove transaction finality.
