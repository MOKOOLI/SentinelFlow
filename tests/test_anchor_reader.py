import pytest

from sentinelflow import anchor_reader


def test_keccak_selector_matches_known_ethereum_selector():
    assert anchor_reader.function_selector("transfer(address,uint256)") == "a9059cbb"


def test_reads_and_matches_anchored_root(monkeypatch):
    expected = "0x" + "ab" * 32
    calls = []

    def fake_rpc(url, method, params):
        calls.append((method, params))
        if method == "eth_chainId":
            return "0x14a34"
        data = params[0]["data"]
        if data.startswith("0x"):
            # Function selector is checked by matching the two calls' distinct signatures.
            if data[2:10] == anchor_reader.function_selector("anchored(bytes32)"):
                return "0x" + "0" * 63 + "1"
            if data[2:10] == anchor_reader.function_selector("getRoot(bytes32)"):
                return expected
        raise AssertionError("Unexpected contract call")

    monkeypatch.setattr(anchor_reader, "_rpc_call", fake_rpc)
    result = anchor_reader.verify_onchain_root(
        "https://rpc.example.test", "0x" + "1" * 40,
        "0x" + "22" * 32, expected,
    )
    assert result["anchored"] is True
    assert result["matches"] is True
    assert result["onchain_root"] == expected
    assert result["mode"] == "read_only"
    assert len(calls) == 3


def test_reports_mismatch_without_claiming_verified(monkeypatch):
    actual = "0x" + "cd" * 32
    monkeypatch.setattr(
        anchor_reader, "_rpc_call",
        lambda url, method, params: (
            "0x14a34" if method == "eth_chainId"
            else ("0x" + "0" * 63 + "1" if params[0]["data"][2:10] == anchor_reader.function_selector("anchored(bytes32)") else actual)
        ),
    )
    result = anchor_reader.verify_onchain_root(
        "https://rpc.example.test", "0x" + "1" * 40,
        "0x" + "22" * 32, "0x" + "ab" * 32,
    )
    assert result["anchored"] is True
    assert result["matches"] is False


def test_rejects_malformed_batch_id():
    with pytest.raises(anchor_reader.ChainVerificationError, match="Batch ID"):
        anchor_reader.verify_onchain_root(
            "https://rpc.example.test", "0x" + "1" * 40,
            "bad", "0x" + "ab" * 32,
        )
