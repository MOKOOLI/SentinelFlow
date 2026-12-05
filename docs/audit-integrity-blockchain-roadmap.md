# Audit integrity and optional blockchain anchoring

## What this feature does today

SentinelFlow can export a deterministic SHA-256 hash chain over a strict allowlist of audit metadata:

- UTC occurrence timestamp
- normalized event type
- SHA-256 digest of the ticket reference
- previous-entry hash and current-entry hash

The exporter deliberately excludes notes, customer names, ticket subjects/messages, response drafts, and arbitrary payload fields. It is an **off-chain integrity proof**, not a blockchain integration. The Streamlit session can rebuild and verify the chain; this alone does not prevent an administrator who controls the source database from rewriting both events and hashes.

## What blockchain anchoring would add

A future anchoring adapter can submit only the final `chain_root` (plus a non-sensitive batch identifier) to a selected public or permissioned chain. An independent verifier could then compare an exported chain root with the value recorded in the transaction. This can make later undetected rewriting harder, subject to the trust model and chain finality.

No raw support data, personal data, customer identifiers, notes, or drafts should ever be written on-chain. A ticket-reference digest is pseudonymous, not guaranteed anonymous; do not treat it as safe personal-data disclosure.

## Not connected yet

This release does not:
- connect to Ethereum, Base, Polygon, or another network;
- create or manage a wallet or private key;
- deploy a smart contract;
- pay gas or submit transactions;
- claim an on-chain timestamp or immutable proof.

A production adapter should be separately reviewed and use a managed signer or narrowly scoped service account, transaction allowlists, chain/network allowlisting, spending limits, confirmation tracking, and key rotation. Do not put wallet private keys in source code, Streamlit session state, or browser code.

## Verification

Run `PYTHONPATH=src pytest -q tests/test_integrity.py`. The integrity page in the app builds a chain from the current session's audit events and workflow-run metadata, then verifies it locally before offering a JSON export.
