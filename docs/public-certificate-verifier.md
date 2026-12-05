Public certificate verifier

The Streamlit Certificate Verification page accepts a SentinelFlow JSON certificate up to 64 KiB. It validates the exact supported schema, Base Sepolia chain identifier, address/hash formats, positive evidence counters, all required successful checks, confirmation threshold and embedded SHA-256 fingerprint.

This is an offline file-integrity check. It detects accidental or malicious modification of the certificate relative to its embedded fingerprint, but it does not authenticate the issuer because the fingerprint is not a digital signature. It does not contact an RPC provider, independently re-check current blockchain state, prove transaction inclusion, or guarantee finality. A future release can add optional live RPC re-verification and issuer signatures after signer/key management is designed.

The page displays only opaque identifiers and cryptographic commitments from the certificate. It does not persist uploaded files or certificate contents.
