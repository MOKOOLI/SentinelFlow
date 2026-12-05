import pytest

from sentinelflow import anchor_reader, receipt_verifier


RPC = "https://rpc.example.test"
ADDRESS = "0x" + "11" * 20
TX = "0x" + "22" * 32
BATCH = "0x" + "33" * 32
ROOT = "0x" + "44" * 32
BLOCK_HASH = "0x" + "55" * 32


def _fake_rpc_factory(monkeypatch, *, confirmations=5, canonical=True, status="0x1"):
    topic0 = "0x" + anchor_reader.keccak256(
        b"AuditRootAnchored(bytes32,bytes32,address,uint256)"
    ).hex()
    receipt = {
        "transactionHash": TX,
        "status": status,
        "blockNumber": "0x64",
        "blockHash": BLOCK_HASH,
        "logs": [{
            "address": ADDRESS,
            "topics": [topic0, BATCH, ROOT, "0x" + "66" * 32],
            "data": "0x" + "0" * 63 + "1",
        }],
    }

    def fake_rpc(url, method, params):
        if method == "eth_chainId":
            return "0x14a34"
        if method == "eth_getTransactionReceipt":
            return receipt
        if method == "eth_getBlockByNumber":
            return {"hash": BLOCK_HASH if canonical else "0x" + "77" * 32}
        if method == "eth_blockNumber":
            return hex(99 + confirmations)
        if method == "eth_call":
            return ROOT
        raise AssertionError(method)

    monkeypatch.setattr(receipt_verifier, "_rpc_call", fake_rpc)


def test_verifies_successful_anchor_receipt(monkeypatch):
    _fake_rpc_factory(monkeypatch)
    result = receipt_verifier.verify_anchor_transaction(
        RPC, ADDRESS, TX, BATCH, ROOT, minimum_confirmations=3
    )
    assert result["verified"] is True
    assert result["status"] == "confirmed"
    assert result["event_verified"] is True
    assert result["storage_matches"] is True


def test_reports_pending_confirmation_threshold(monkeypatch):
    _fake_rpc_factory(monkeypatch, confirmations=1)
    result = receipt_verifier.verify_anchor_transaction(
        RPC, ADDRESS, TX, BATCH, ROOT, minimum_confirmations=3
    )
    assert result["verified"] is True
    assert result["status"] == "pending_confirmations"


def test_rejects_reverted_transaction(monkeypatch):
    _fake_rpc_factory(monkeypatch, status="0x0")
    with pytest.raises(receipt_verifier.ChainVerificationError, match="did not succeed"):
        receipt_verifier.verify_anchor_transaction(RPC, ADDRESS, TX, BATCH, ROOT)


def test_rejects_noncanonical_receipt_block(monkeypatch):
    _fake_rpc_factory(monkeypatch, canonical=False)
    with pytest.raises(receipt_verifier.ChainVerificationError, match="no longer canonical"):
        receipt_verifier.verify_anchor_transaction(RPC, ADDRESS, TX, BATCH, ROOT)


def test_rejects_invalid_transaction_hash():
    with pytest.raises(receipt_verifier.ChainVerificationError, match="Transaction hash"):
        receipt_verifier.verify_anchor_transaction(RPC, ADDRESS, "bad", BATCH, ROOT)


def test_rejects_missing_matching_event(monkeypatch):
    _fake_rpc_factory(monkeypatch)
    original = receipt_verifier._rpc_call

    def fake_rpc(url, method, params):
        result = original(url, method, params)
        if method == "eth_getTransactionReceipt":
            result["logs"] = []
        return result

    monkeypatch.setattr(receipt_verifier, "_rpc_call", fake_rpc)
    with pytest.raises(receipt_verifier.ChainVerificationError, match="exactly one"):
        receipt_verifier.verify_anchor_transaction(RPC, ADDRESS, TX, BATCH, ROOT)
