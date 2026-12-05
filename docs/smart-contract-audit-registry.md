# Smart contract audit-root registry

## Scope

`contracts/AuditRootRegistry.sol` is a minimal append-only registry for already verified audit chain roots. It stores only:

- an opaque `bytes32` batch identifier;
- a `bytes32` SHA-256 chain root;
- the writer address and block timestamp in an event.

It does not store audit entries, ticket references, names, customer messages, notes, drafts, or other source payloads. The batch identifier must be a non-identifying hash of an opaque batch label. Never put personal data in transaction calldata, events, or identifiers.

## Security model

- The deployer is the immutable owner.
- Only owner-authorized writer addresses may anchor roots.
- The owner can revoke a writer.
- Each batch identifier is write-once and cannot be overwritten.
- Zero identifiers and roots are rejected.
- There is no upgrade, arbitrary call, token, withdrawal, or automatic transaction behavior.

The owner remains a privileged trust point and can authorize additional writers. Production deployment should use a multisig or managed governance process, not an individual hot wallet. A compromised authorized writer can anchor a false root for a new batch, although it cannot overwrite an existing batch.

## Test locally

Install Foundry, then run:

```bash
forge test -vvv
```

The GitHub Actions workflow runs the same tests when contract files change. Tests cover writer authorization, revocation, owner restrictions, zero values, and write-once behavior.

## Testnet rollout gates

1. Review the Solidity code and threat model independently.
2. Pin the intended chain ID and deployer/writer identities.
3. Deploy to Base Sepolia only after review; never use a mainnet key for testnet.
4. Verify the deployed source code and constructor configuration.
5. Exercise a synthetic audit root and independently read the emitted event and stored root.
6. Confirm transaction finality and reorganization handling through independent RPC providers.
7. Only then implement a production signer adapter with spend limits, allowlists, idempotency, operator approval, key rotation, and monitoring.

This repository change does not deploy the contract or submit transactions. A passing Foundry test suite is not a security audit.
