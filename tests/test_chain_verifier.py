import json
from io import BytesIO

import pytest

from sentinelflow import chain_verifier as verifier


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return self.payload[:size]


def test_verifies_chain_and_deployed_bytecode(monkeypatch):
    responses = iter([
        {"jsonrpc": "2.0", "id": 1, "result": "0x14a34"},
        {"jsonrpc": "2.0", "id": 1, "result": "0x60016000"},
    ])
    monkeypatch.setattr(verifier, "urlopen", lambda *a, **k: FakeResponse(next(responses)))
    result = verifier.verify_deployment(
        "https://rpc.example.test", "0x" + "1" * 40
    )
    assert result["verified"] is True
    assert result["chain_id"] == 84532
    assert result["bytecode_bytes"] == 4
    assert result["mode"] == "read_only"


def test_rejects_non_https_rpc():
    with pytest.raises(verifier.ChainVerificationError, match="HTTPS"):
        verifier.verify_deployment("http://rpc.example.test", "0x" + "1" * 40)


def test_rejects_wrong_chain(monkeypatch):
    monkeypatch.setattr(
        verifier, "_rpc_call", lambda *a, **k: "0x1"
    )
    with pytest.raises(verifier.ChainVerificationError, match="not Base Sepolia"):
        verifier.verify_deployment("https://rpc.example.test", "0x" + "1" * 40)


def test_rejects_empty_bytecode(monkeypatch):
    results = iter(["0x14a34", "0x"])
    monkeypatch.setattr(verifier, "_rpc_call", lambda *a, **k: next(results))
    with pytest.raises(verifier.ChainVerificationError, match="bytecode"):
        verifier.verify_deployment("https://rpc.example.test", "0x" + "1" * 40)


def test_rejects_malformed_address():
    with pytest.raises(verifier.ChainVerificationError, match="address"):
        verifier.verify_deployment("https://rpc.example.test", "not-an-address")
