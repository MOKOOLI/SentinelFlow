Anchor transaction receipt verification

The read-only receipt verifier checks the Base Sepolia chain ID, transaction receipt hash and success status, the canonical block hash, exactly one AuditRootAnchored event emitted by the configured registry with the expected indexed batch ID and root, current getRoot(batchId) storage, and the requested confirmation threshold.

A receipt below the confirmation threshold is reported as pending_confirmations, not final. A receipt whose block hash differs from the canonical block is rejected as a possible reorganization. Failed transactions, missing or duplicate matching events, malformed RPC responses, and storage mismatches fail closed.

This is a single-RPC observation. It is not a formal cryptographic inclusion proof and does not guarantee finality. Use the independent multi-RPC cross-check for stronger corroboration. The verifier never signs, broadcasts, or submits transactions and never uses private keys. Only opaque batch IDs and hash roots should be used.
