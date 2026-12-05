from sentinelflow import trust_dashboard
from sentinelflow.chain_verifier import ChainVerificationError


def test_inspect_rpc_provider_reports_safe_base_sepolia_metadata(monkeypatch):
    values = iter(["0x14c34", "0x100"])
    monkeypatch.setattr(trust_dashboard, "_rpc_call", lambda *args: next(values))
    result = trust_dashboard.inspect_rpc_provider("https://rpc.example.test")
    assert result == {
        "healthy": True,
        "network": "Base Sepolia",
        "chain_id": 84532,
        "latest_block": 256,
        "mode": "read_only",
    }
    assert "rpc.example.test" not in str(result)


def test_inspect_rpc_provider_rejects_non_https():
    try:
        trust_dashboard.inspect_rpc_provider("http://rpc.example.test")
    except ChainVerificationError:
        pass
    else:
        raise AssertionError("non-HTTPS endpoint should be rejected")


def test_summarize_provider_health_detects_block_divergence():
    result = trust_dashboard.summarize_provider_health([
        {"healthy": True, "latest_block": 100},
        {"healthy": True, "latest_block": 112},
    ])
    assert result["status"] == "block_height_divergence"
    assert result["block_spread"] == 12


def test_summarize_provider_health_detects_unhealthy_network():
    result = trust_dashboard.summarize_provider_health([
        {"healthy": True, "latest_block": 100},
        {"healthy": False, "latest_block": 101},
    ])
    assert result["status"] == "provider_unhealthy"


def test_empty_provider_list_is_not_configured():
    assert trust_dashboard.summarize_provider_health([])["status"] == "not_configured"
