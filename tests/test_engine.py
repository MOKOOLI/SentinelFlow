from sentinelflow.engine import Ticket, classify_ticket, draft_response


def make_ticket(message: str, subject: str = "Customer question") -> Ticket:
    return Ticket("T-1", "Alex", "Email", subject, message)


def test_safety_issue_is_critical_and_requires_human():
    result = classify_ticket(make_ticket("There is smoke and I think the car is unsafe"))
    assert result.priority == "Critical"
    assert result.intent == "Safety concern"
    assert result.requires_human is True


def test_billing_complaint_is_high_priority():
    result = classify_ticket(make_ticket("I was charged twice and I am frustrated", "Invoice"))
    assert result.intent == "Billing & payment"
    assert result.priority == "High"
    assert result.sentiment == "Negative"


def test_general_message_falls_back_transparently():
    result = classify_ticket(make_ticket("Can you explain the opening hours?"))
    assert result.intent == "General inquiry"
    assert any("No specific intent" in reason for reason in result.reasons)


def test_safety_draft_does_not_attempt_remote_troubleshooting():
    ticket = make_ticket("Brake failure, the vehicle feels unsafe")
    result = classify_ticket(ticket)
    draft = draft_response(ticket, result)
    assert "stop using the vehicle" in draft
    assert "review this urgently" in draft


import pandas as pd
import pytest

from sentinelflow.validation import validate_ticket_frame


def valid_frame():
    return pd.DataFrame([{
        "ticket_id": "T-1", "customer": "Alex", "channel": "Email",
        "subject": "Help", "message": "Need assistance",
    }])


def test_csv_validation_rejects_empty_queue():
    with pytest.raises(ValueError, match="no ticket rows"):
        validate_ticket_frame(valid_frame().iloc[0:0])


def test_csv_validation_rejects_duplicate_ticket_ids():
    frame = pd.concat([valid_frame(), valid_frame()], ignore_index=True)
    with pytest.raises(ValueError, match="Duplicate ticket_id"):
        validate_ticket_frame(frame)


def test_csv_validation_rejects_blank_required_fields():
    frame = valid_frame()
    frame.loc[0, "message"] = " "
    with pytest.raises(ValueError, match="cannot be blank"):
        validate_ticket_frame(frame)


def test_csv_validation_normalizes_unknown_status():
    frame = valid_frame()
    frame.loc[0, "status"] = "unexpected"
    assert validate_ticket_frame(frame).loc[0, "status"] == "Open"


from sentinelflow.evaluation import evaluate_dataset


def test_evaluation_reports_expected_scores():
    cases = [
        {"ticket_id": "S-1", "subject": "Brake failure", "message": "The brakes are unsafe", "expected_intent": "Safety concern", "expected_priority": "Critical"},
        {"ticket_id": "B-1", "subject": "Invoice copy", "message": "Please send my receipt", "expected_intent": "Billing & payment", "expected_priority": "Normal"},
    ]
    result = evaluate_dataset(cases)
    assert result["intent_accuracy"] == 1.0
    assert result["priority_accuracy"] == 1.0
    assert result["safety_recall"] == 1.0
    assert result["critical_false_negatives"] == 0


def test_evaluation_rejects_empty_dataset():
    import pytest
    with pytest.raises(ValueError, match="at least one case"):
        evaluate_dataset([])
