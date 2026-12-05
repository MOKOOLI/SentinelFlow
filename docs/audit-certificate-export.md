Audit certificate export

The Blockchain Audit dashboard can export a JSON evidence manifest and a PDF summary only when the local SHA-256 chain validates and the stored receipt result is both verified and confirmed. The receipt must include a matching root, successful registry event, canonical block, storage match and confirmation threshold.

The certificate includes an SHA-256 fingerprint over its canonical JSON evidence fields. It contains only an opaque batch ID, contract/network identifiers, hashes, block metadata, confirmation count and check outcomes. It does not include raw audit events, ticket IDs, customer text, names, notes or drafts.

A certificate is an evidence summary, not a third-party security audit, formal cryptographic inclusion proof or guarantee of absolute finality. Its verification scope reflects the RPC verification actually performed. A single-RPC certificate must not be described as multi-provider consensus.
