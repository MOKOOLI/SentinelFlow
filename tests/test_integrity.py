from copy import deepcopy

from sentinelflow.integrity import build_hash_chain, verify_hash_chain


def test_hash_chain_verifies_and_excludes_unapproved_fields():
    chain = build_hash_chain([
        {
            "time": "2026-12-05T10:00:00+00:00",
            "ticket": "DEMO-001",
            "decision": "Approved",
            "note": "must not be copied",
            "message": "private customer content",
        },
        {"time": "2026-12-05T10:01:00+00:00", "ticket": "DEMO-002", "decision": "Escalated"},
    ])
    result = verify_hash_chain(chain)
    assert result == {"valid": True, "checked_entries": 2, "reason": "verified"}
    rendered = str(chain)
    assert "must not be copied" not in rendered
    assert "private customer content" not in rendered
    assert "DEMO-001" not in rendered


def test_hash_chain_detects_event_tampering():
    chain = build_hash_chain([{"time": "2026-12-05T10:00:00Z", "decision": "Approved"}])
    altered = deepcopy(chain)
    altered["entries"][0]["event_type"] = "Escalated"
    assert verify_hash_chain(altered)["valid"] is False


def test_hash_chain_detects_reordering_or_link_tampering():
    chain = build_hash_chain([
        {"time": "2026-12-05T10:00:00Z", "decision": "Approved"},
        {"time": "2026-12-05T10:01:00Z", "decision": "Escalated"},
    ])
    altered = deepcopy(chain)
    altered["entries"][1]["previous_hash"] = "f" * 64
    assert verify_hash_chain(altered)["reason"] == "chain_link_mismatch"


def test_empty_chain_has_verifiable_genesis_root():
    chain = build_hash_chain([])
    assert chain["chain_root"] == chain["genesis_hash"]
    assert verify_hash_chain(chain)["valid"] is True


def test_missing_timestamp_fails_closed():
    try:
        build_hash_chain([{"decision": "Approved"}])
    except ValueError as exc:
        assert "timestamp" in str(exc)
    else:
        raise AssertionError("Expected missing timestamp to be rejected")
