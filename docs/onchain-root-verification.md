# On-chain audit root verification

The read-only verifier calls the deployed registry's `anchored(bytes32)` and
`getRoot(bytes32)` view functions through JSON-RPC, then compares the returned
root with a locally recomputed SHA-256 chain root.

## Inputs

- Base Sepolia HTTPS RPC endpoint.
- Registry contract address.
- Opaque 32-byte batch identifier.
- Expected 32-byte local audit root.

## Result semantics

- `anchored=true` means the contract reports that the batch ID was anchored.
- `matches=true` means the stored root exactly equals the supplied expected root.
- A mismatch is returned as `matches=false`, never as successful verification.
- Inconsistent contract state or malformed RPC responses fail closed.

## Security and limitations

This is read-only: it does not sign, submit, or broadcast transactions. The
batch identifier and root must be opaque commitments, never customer data.
A single RPC provider is a trust dependency; high-assurance deployments should
repeat the same reads against independently operated providers and compare
results. This check does not prove source-code equivalence or transaction
finality, and the expected root must come from a separately validated local
audit export. No live contract or RPC endpoint is configured by this change.
