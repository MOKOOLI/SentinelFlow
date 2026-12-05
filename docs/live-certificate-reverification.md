# Live certificate re-verification (read-only)

The public certificate verifier can optionally perform a fresh read-only check of the receipt against two configured RPC endpoints.

## Configuration

Set `SENTINELFLOW_BASE_SEPOLIA_RPC_URLS` to two comma-separated HTTPS JSON-RPC endpoints operated by distinct hostnames. Endpoint values are never rendered in the UI or returned in results. The verifier rejects duplicate hostnames and validates the expected Base Sepolia chain ID through the receipt verifier.

## Checks

Each provider independently checks the transaction receipt, successful transaction status, registry event matching the certificate batch ID and audit root, canonical receipt block hash, current contract storage root, and confirmation threshold. The service compares the observed chain identity and receipt evidence across providers.

A provider failure, disagreement, or insufficient confirmations never produces a verified result. The offline fingerprint result and live RPC result are displayed separately.

## Security and limits

- Only HTTPS endpoints are accepted by the shared chain verifier.
- No wallet, private key, transaction signing, or transaction submission is used.
- RPC endpoints are server-side environment configuration; users cannot submit arbitrary URLs (SSRF protection).
- Uploaded certificate contents are processed in the current app session and are not persisted by this feature.
- Two RPC providers are corroborating sources, not a cryptographic inclusion proof, issuer signature, or absolute finality guarantee.
- The certificate schema and offline fingerprint are checked before live verification.
