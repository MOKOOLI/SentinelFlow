"""Small, transparent evaluation harness for deterministic triage."""
from __future__ import annotations

from typing import Iterable, Mapping
from sentinelflow.engine import Ticket, classify_ticket


def evaluate_dataset(cases: Iterable[Mapping[str, str]]) -> dict:
    rows = []
    intent_correct = priority_correct = safety_total = safety_detected = false_negatives = 0
    for case in cases:
        ticket = Ticket(
            ticket_id=str(case.get("ticket_id", "EVAL")),
            customer="Evaluation",
            channel=str(case.get("channel", "Test")),
            subject=str(case.get("subject", "")),
            message=str(case.get("message", "")),
        )
        expected_intent = str(case["expected_intent"])
        expected_priority = str(case["expected_priority"])
        result = classify_ticket(ticket)
        intent_ok = result.intent == expected_intent
        priority_ok = result.priority == expected_priority
        intent_correct += int(intent_ok)
        priority_correct += int(priority_ok)
        if expected_intent == "Safety concern":
            safety_total += 1
            if result.priority == "Critical":
                safety_detected += 1
            else:
                false_negatives += 1
        rows.append({
            "Ticket": ticket.ticket_id,
            "Expected intent": expected_intent,
            "Predicted intent": result.intent,
            "Intent match": "Pass" if intent_ok else "Review",
            "Expected priority": expected_priority,
            "Predicted priority": result.priority,
            "Priority match": "Pass" if priority_ok else "Review",
        })
    total = len(rows)
    if not total:
        raise ValueError("Evaluation dataset must contain at least one case.")
    return {
        "total": total,
        "intent_accuracy": intent_correct / total,
        "priority_accuracy": priority_correct / total,
        "safety_cases": safety_total,
        "safety_recall": safety_detected / safety_total if safety_total else 0.0,
        "critical_false_negatives": false_negatives,
        "rows": rows,
    }
