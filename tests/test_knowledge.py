from sentinelflow.knowledge import build_policy_context, retrieve_policy


def test_retrieval_returns_traceable_safety_policy():
    match = retrieve_policy("Brake failure", "The vehicle feels unsafe and there is smoke")
    assert match is not None
    assert match["policy_id"] == "DEMO-SAF-001"
    assert "brake" in match["matched_terms"]
    assert "Immediate escalation" in build_policy_context(match)


def test_retrieval_abstains_when_no_policy_matches():
    match = retrieve_policy("Opening hours", "Where can I find your weekend schedule?")
    assert match is None


def test_retrieval_does_not_claim_score_is_probability():
    match = retrieve_policy("Invoice payment", "I was charged twice")
    assert match is not None
    assert 0 < match["score"] <= 1
    assert "Billing" in match["title"]
