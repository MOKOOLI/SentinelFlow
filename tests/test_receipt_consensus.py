import pytest

from sentinelflow import receipt_consensus
from sentinelflow.chain_verifier import ChainVerificationError

CERT = {
    "contract_address": "0x" + "11" * 20,
    "transaction_hash": "0x" + "22" * 32,
    "batch_id": "0x" + "33" * 32,
    "audit_root": "0x" + "44" * 32,
    "required_confirmations": 3,
}
URLS = ["https://rpc-one.example.test", "https://rpc-two.example.test"]


def _result(**overrides):
    result = {
        "verified": True, "status": "confirmed", "network": "Base Sepolia",
        "chain_id": 84532, "transaction_hash": CERT["transaction_hash"],
        "contract_address": CERT["contract_address"], "batch_id": CERT["batch_id"],
        "anchored_root": CERT["audit_root"], "block_number": 100,
        "block_hash": "0x" + "55" * 32, "confirmations": 5,
        "required_confirmations": 3, "event_verified": True,
        "canonical_block_verified": True, "storage_matches": True,
    }
    result.update(overrides)
    return result


def test_requires_two_distinct_rpc_hosts():
    with pytest.raises(ChainVerificationError, match="two independent"):
        receipt_consensus.verify_certificate_live([URLS[0]], CERT)
    with pytest.raises(ChainVerificationError, match="distinct hostnames"):
        receipt_consensus.verify_certificate_live(
            [URLS[0], "https://rpc-one.example.test/other"], CERT
        )


def test_two_provider_agreement_confirms_certificate(monkeypatch):
    monkeypatch.setattr(
        receipt_consensus, "verify_anchor_transaction",
        lambda *args, **kwargs: _result(),
    )
    result = receipt_consensus.verify_certificate_live(URLS, CERT)
    assert result["verified"] is True
    assert result["status"] == "confirmed_agreement"
    assert result["providers_responded"] == 2


def test_provider_disagreement_fails_closed(monkeypatch):
    values = iter([_result(), _result(block_hash="0x" + "66" * 32)])
    monkeypatch.setattr(
        receipt_consensus, "verify_anchor_transaction",
        lambda *args, **kwargs: next(values),
    )
    result = receipt_consensus.verify_certificate_live(URLS, CERT)
    assert result["verified"] is False
    assert result["status"] == "provider_disagreement"


def test_pending_confirmations_are_not_live_verified(monkeypatch):
    monkeypatch.setattr(
        receipt_consensus, "verify_anchor_transaction",
        lambda *args, **kwargs: _result(status="pending_confirmations"),
    )
    result = receipt_consensus.verify_certificate_live(URLS, CERT)
    assert result["verified"] is False
    assert result["status"] == "pending_confirmations"


def test_any_provider_failure_fails_closed(monkeypatch):
    calls = iter([_result(), ChainVerificationError("private endpoint detail")])

    def fake(*args, **kwargs):
        item = next(calls)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(receipt_consensus, "verify_anchor_transaction", fake)
    result = receipt_consensus.verify_certificate_live(URLS, CERT)
    assert result["verified"] is False
    assert result["status"] == "provider_failure"
    assert "private endpoint detail" not in str(result)


def test_does_not_accept_boolean_confirmation_threshold():
    cert = {**CERT, "required_confirmations": True}
    with pytest.raises(ChainVerificationError, match="threshold"):
        receipt_consensus.verify_certificate_live(URLS, cert)
