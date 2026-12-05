from copy import deepcopy

import pytest

from sentinelflow.anchoring import build_anchor_commitment, validate_anchor_receipt
from sentinelflow.integrity import build_hash_chain


def _chain():
    return build_hash_chain([{
        "time": "2026-12-05T10:00:00Z",
        "ticket": "SYNTHETIC-001",
        "decision": "human_approved",
        "message": "private customer message",
        "name": "Private Person",
    }])


def _receipt(root, **overrides):
    receipt = {
        "chain_id": 8453,
        "transaction_hash": "0x" + "a" * 64,
        "block_number": 12345,
        "confirmations": 3,
        "anchored_root": root,
        "status": "confirmed",
    }
    receipt.update(overrides)
    return receipt


def test_commitment_contains_only_root_and_opaque_batch_id():
    chain = _chain()
    commitment = build_anchor_commitment(chain, batch_id="batch-20261205-001")
    rendered = str(commitment)
    assert chain["chain_root"] in rendered
    assert "private customer message" not in rendered
    assert "Private Person" not in rendered
    assert "SYNTHETIC-001" not in rendered
    assert "entries" not in commitment
    assert commitment["status"] == "prepared_not_submitted"


def test_invalid_chain_cannot_be_prepared_for_anchoring():
    chain = deepcopy(_chain())
    chain["entries"][0]["event_type"] = "tampered"
    with pytest.raises(ValueError, match="invalid audit chain"):
        build_anchor_commitment(chain, batch_id="batch-001")


@pytest.mark.parametrize("batch_id", ["", "customer@example.com", "contains spaces", "x" * 65])
def test_unsafe_batch_ids_are_rejected(batch_id):
    with pytest.raises(ValueError, match="Batch ID"):
        build_anchor_commitment(_chain(), batch_id=batch_id)


def test_confirmed_receipt_must_match_root_and_allowed_chain():
    commitment = build_anchor_commitment(_chain(), batch_id="batch-001")
    result = validate_anchor_receipt(
        commitment, _receipt(commitment["chain_root"]),
        allowed_chain_ids={8453}, minimum_confirmations=2,
    )
    assert result["valid"] is True
    assert result["status"] == "confirmed"


def test_unapproved_chain_and_root_mismatch_are_rejected():
    commitment = build_anchor_commitment(_chain(), batch_id="batch-001")
    bad_chain = validate_anchor_receipt(
        commitment, _receipt(commitment["chain_root"]),
        allowed_chain_ids={1},
    )
    assert bad_chain["reason"] == "unapproved_chain"
    bad_root = validate_anchor_receipt(
        commitment, _receipt("f" * 64),
        allowed_chain_ids={8453},
    )
    assert bad_root["reason"] == "root_mismatch"


def test_insufficient_confirmations_remain_pending():
    commitment = build_anchor_commitment(_chain(), batch_id="batch-001")
    result = validate_anchor_receipt(
        commitment, _receipt(commitment["chain_root"], confirmations=1),
        allowed_chain_ids={8453}, minimum_confirmations=5,
    )
    assert result["valid"] is True
    assert result["status"] == "pending_confirmations"


def test_malformed_receipt_fails_closed():
    commitment = build_anchor_commitment(_chain(), batch_id="batch-001")
    result = validate_anchor_receipt(
        commitment, {"chain_id": "not-a-number"},
        allowed_chain_ids={8453},
    )
    assert result == {
        "valid": False, "status": "invalid", "reason": "malformed_receipt"
    }
