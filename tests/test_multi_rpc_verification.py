import pytest

from sentinelflow import anchor_reader


def test_multi_rpc_requires_two_distinct_hosts():
    with pytest.raises(anchor_reader.ChainVerificationError, match="two independent"):
        anchor_reader.verify_onchain_root_multi(
            ["https://one.example"], "0x" + "1" * 40,
            "0x" + "22" * 32, "0x" + "ab" * 32,
        )
    with pytest.raises(anchor_reader.ChainVerificationError, match="distinct hostnames"):
        anchor_reader.verify_onchain_root_multi(
            ["https://one.example/a", "https://one.example/b"],
            "0x" + "1" * 40, "0x" + "22" * 32, "0x" + "ab" * 32,
        )


def test_multi_rpc_reports_agreement(monkeypatch):
    expected = "0x" + "ab" * 32
    def fake_verify(url, address, batch, root):
        return {
            "network": "Base Sepolia", "chain_id": 84532,
            "anchored": True, "onchain_root": expected,
            "matches": True,
        }
    monkeypatch.setattr(anchor_reader, "verify_onchain_root", fake_verify)
    result = anchor_reader.verify_onchain_root_multi(
        ["https://rpc-one.example", "https://rpc-two.example"],
        "0x" + "1" * 40, "0x" + "22" * 32, expected,
    )
    assert result["consensus"] is True
    assert result["matches"] is True
    assert result["providers_responded"] == 2


def test_multi_rpc_detects_provider_disagreement(monkeypatch):
    roots = iter(["0x" + "ab" * 32, "0x" + "cd" * 32])
    def fake_verify(url, address, batch, root):
        actual = next(roots)
        return {
            "network": "Base Sepolia", "chain_id": 84532,
            "anchored": True, "onchain_root": actual,
            "matches": actual == root,
        }
    monkeypatch.setattr(anchor_reader, "verify_onchain_root", fake_verify)
    result = anchor_reader.verify_onchain_root_multi(
        ["https://rpc-one.example", "https://rpc-two.example"],
        "0x" + "1" * 40, "0x" + "22" * 32, "0x" + "ab" * 32,
    )
    assert result["consensus"] is False
    assert result["status"] == "provider_disagreement"
    assert result["matches"] is False


def test_multi_rpc_fails_closed_when_provider_errors(monkeypatch):
    def fake_verify(url, address, batch, root):
        if "two" in url:
            raise anchor_reader.ChainVerificationError("RPC request failed.")
        return {
            "network": "Base Sepolia", "chain_id": 84532,
            "anchored": True, "onchain_root": root, "matches": True,
        }
    monkeypatch.setattr(anchor_reader, "verify_onchain_root", fake_verify)
    result = anchor_reader.verify_onchain_root_multi(
        ["https://rpc-one.example", "https://rpc-two.example"],
        "0x" + "1" * 40, "0x" + "22" * 32, "0x" + "ab" * 32,
    )
    assert result["consensus"] is False
    assert result["status"] == "provider_failure"
