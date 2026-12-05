# Enterprise Trust Dashboard

The Streamlit page `pages/5_Enterprise_Trust_Dashboard.py` provides a privacy-minimized operational view of configured Base Sepolia RPC providers.

## Configuration

Set `SENTINELFLOW_BASE_SEPOLIA_RPC_URLS` to comma-separated HTTPS JSON-RPC endpoints. Use at least two providers with distinct hostnames for redundancy. Endpoint URLs are never rendered or included in the dashboard history.

## Checks and interpretation

The health check reads only `eth_chainId` and `eth_blockNumber`. It reports provider response count, expected network, block-height spread and basic health. It does not verify a specific certificate, transaction receipt, registry event, contract storage value, or finality. Use the Certificate Verifier page for per-certificate live verification.

History is kept only in Streamlit session state, capped at 25 entries, and cleared when the session resets. No endpoint URLs, customer data, transaction payloads, or secrets are persisted.

No wallet, private key, transaction signing, or transaction submission is used.
