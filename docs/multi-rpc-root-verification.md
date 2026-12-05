Multi-RPC audit root comparison

Configure at least two HTTPS JSON-RPC endpoints in SENTINELFLOW_BASE_SEPOLIA_RPC_URLS, separated by commas. The dashboard compares the contract's anchored(bytes32) and getRoot(bytes32) reads across distinct endpoint hostnames.

Outcomes
- agreement: every configured endpoint returned the same chain, anchor flag, and stored root.
- provider_disagreement: successful endpoints returned different contract observations. This must not be treated as verified.
- provider_failure: one or more endpoints could not be checked. This is not consensus and must not be presented as successful verification.

At least two distinct hostnames are required. Different hostnames do not prove independent ownership or infrastructure; operators must choose providers with separate operational control. For stronger assurance, run an owned node or compare additional providers and independently validate finality.

This remains read-only. No wallet, private key, transaction, or customer data is used. A matching multi-RPC response is corroboration, not a cryptographic storage proof or a guarantee against collusion between providers.
