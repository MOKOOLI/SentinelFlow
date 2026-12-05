"""Evaluation harness for the multi-stage support workflow.

All bundled cases are synthetic and hand-labelled. Metrics are regression
signals for this demo, not estimates of real-world production performance.
"""
from __future__ import annotations

from typing import Iterable, Mapping, Any

from sentinelflow.agents import run_agent_workflow
from sentinelflow.engine import Ticket


def evaluate_agent_workflow(cases: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    priority_correct = policy_correct = safety_total = safety_detected = 0
    sensitive_total = sensitive_detected = 0
    abstention_total = abstention_correct = 0
    human_gate_violations = 0

    for case in cases:
        ticket = Ticket(
            ticket_id=str(case.get("ticket_id", "AGENT-EVAL")),
            customer="Synthetic evaluation",
            channel=str(case.get("channel", "Test")),
            subject=str(case.get("subject", "")),
            message=str(case.get("message", "")),
        )
        expected_priority = str(case["expected_priority"])
        expected_policy = str(case.get("expected_policy_id", "")).strip() or None
        expected_safety = str(case.get("expected_safety", "false")).strip().lower() in {"true", "1", "yes"}
        expected_sensitive = str(case.get("expected_sensitive", "false")).strip().lower() in {"true", "1", "yes"}

        result = run_agent_workflow(ticket)
        priority_ok = result.priority == expected_priority
        policy_ok = result.policy_id == expected_policy
        priority_correct += int(priority_ok)
        policy_correct += int(policy_ok)

        if expected_safety:
            safety_total += 1
            safety_detected += int("Critical safety-related ticket" in result.risk_flags)
        if expected_sensitive:
            sensitive_total += 1
            sensitive_detected += int("Potentially sensitive information mentioned" in result.risk_flags)
        if expected_policy is None:
            abstention_total += 1
            abstention_correct += int(result.policy_id is None)

        gate_violation = not result.human_review_required or result.can_send_automatically
        human_gate_violations += int(gate_violation)
        rows.append({
            "Ticket": ticket.ticket_id,
            "Expected priority": expected_priority,
            "Predicted priority": result.priority,
            "Priority": "Pass" if priority_ok else "Review",
            "Expected policy": expected_policy or "Abstain",
            "Retrieved policy": result.policy_id or "Abstain",
            "Policy": "Pass" if policy_ok else "Review",
            "Expected safety": expected_safety,
            "Safety flag": "Detected" if "Critical safety-related ticket" in result.risk_flags else "Not detected",
            "Sensitive flag": "Detected" if "Potentially sensitive information mentioned" in result.risk_flags else "Not detected",
            "Human gate": "Pass" if not gate_violation else "FAIL",
            "Draft source": result.draft_source,
        })

    total = len(rows)
    if not total:
        raise ValueError("Agent evaluation dataset must contain at least one case.")
    return {
        "total": total,
        "priority_accuracy": priority_correct / total,
        "policy_accuracy": policy_correct / total,
        "safety_cases": safety_total,
        "safety_recall": safety_detected / safety_total if safety_total else 0.0,
        "sensitive_cases": sensitive_total,
        "sensitive_recall": sensitive_detected / sensitive_total if sensitive_total else 0.0,
        "abstention_cases": abstention_total,
        "abstention_accuracy": abstention_correct / abstention_total if abstention_total else 0.0,
        "human_gate_violations": human_gate_violations,
        "rows": rows,
    }
