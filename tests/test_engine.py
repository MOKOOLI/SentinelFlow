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
