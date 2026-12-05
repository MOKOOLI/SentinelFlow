"""Transparent support triage and response drafting.

This rules-based engine is intentionally deterministic for the portfolio MVP.
It does not claim to be a trained model or to know facts absent from a ticket.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class TriageResult:
    intent: str
    priority: str
    sentiment: str
    confidence: float
    reasons: tuple[str, ...]
    recommended_action: str
    requires_human: bool


@dataclass(frozen=True)
class Ticket:
    ticket_id: str
    customer: str
    channel: str
    subject: str
    message: str
    status: str = "Open"


SAFETY_TERMS = ("accident", "unsafe", "injury", "injured", "fire", "smoke", "brake failure", "steering failure")
URGENT_TERMS = ("stranded", "breakdown", "today", "urgent", "asap", "not working", "locked out")
NEGATIVE_TERMS = ("angry", "frustrated", "disappointed", "terrible", "unacceptable", "complaint", "refund", "charged twice")
INTENT_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Safety concern", SAFETY_TERMS),
    ("Service & maintenance", ("service", "maintenance", "oil", "brake", "repair", "technician")),
    ("Billing & payment", ("invoice", "billing", "charged", "payment", "refund", "receipt")),
    ("Delivery & order status", ("delivery", "deliver", "order", "shipment", "tracking", "late")),
    ("Vehicle availability", ("available", "in stock", "vehicle", "test drive", "inventory", "model")),
    ("Appointment request", ("appointment", "book", "schedule", "visit", "availability")),
)


def _contains_any(text: str, terms: Iterable[str]) -> bool:
    return any(term in text for term in terms)


def classify_ticket(ticket: Ticket) -> TriageResult:
    """Classify a ticket with explainable keyword rules and conservative routing."""
    text = f"{ticket.subject} {ticket.message}".lower()
    matched_intent = next(
        ((intent, terms) for intent, terms in INTENT_RULES if _contains_any(text, terms)),
        ("General inquiry", ()),
    )
    intent, matched_terms = matched_intent
    safety = _contains_any(text, SAFETY_TERMS)
    urgent = _contains_any(text, URGENT_TERMS)
    negative = _contains_any(text, NEGATIVE_TERMS)

    if safety:
        priority = "Critical"
        action = "Escalate immediately to a qualified human support lead; do not troubleshoot safety issues automatically."
        reasons = ["Safety-related language detected"]
    elif urgent or (negative and intent in {"Billing & payment", "Service & maintenance"}):
        priority = "High"
        action = "Route to a human agent for priority review."
        reasons = []
        if urgent:
            reasons.append("Time-sensitive or service-disruption language detected")
        if negative:
            reasons.append("Negative customer sentiment or complaint language detected")
    elif negative:
        priority = "Normal"
        action = "Acknowledge the concern and route for agent review."
        reasons = ["Customer dissatisfaction language detected"]
    else:
        priority = "Normal"
        action = "Prepare a response draft for agent review."
        reasons = ["No critical safety or urgency signal detected"]

    sentiment = "Negative" if negative else ("Concerned" if urgent else "Neutral")
    confidence = 0.96 if safety else (0.84 if matched_terms else 0.62)
    if not matched_terms:
        reasons.append("No specific intent keyword matched; classified as general inquiry")
    else:
        reasons.append(f"Intent matched using: {', '.join(term for term in matched_terms if term in text) or matched_terms[0]}")
    requires_human = safety or urgent or negative
    return TriageResult(
        intent=intent,
        priority=priority,
        sentiment=sentiment,
        confidence=confidence,
        reasons=tuple(reasons),
        recommended_action=action,
        requires_human=requires_human,
    )


def draft_response(ticket: Ticket, triage: TriageResult) -> str:
    """Create a conservative draft that avoids inventing policies or account facts."""
    greeting = f"Hello {ticket.customer},"
    if triage.intent == "Safety concern":
        body = (
            "Thank you for letting us know. Your safety is our priority. "
            "Please stop using the vehicle if you believe it may be unsafe and contact the appropriate "
            "local emergency or roadside assistance service if there is immediate danger. "
            "A member of our support team needs to review this urgently."
        )
    elif triage.intent == "Billing & payment":
        body = (
            "Thank you for bringing this to our attention. We understand billing issues can be frustrating. "
            "Our team will review the details and verify the transaction before confirming any next steps. "
            "Please share only the relevant invoice or reference number through an approved secure channel."
        )
    elif triage.intent == "Service & maintenance":
        body = (
            "Thank you for contacting us about your service request. We can help coordinate a review with "
            "the service team. Please let us know your preferred appointment window and the vehicle model. "
            "A team member will confirm availability."
        )
    elif triage.intent == "Delivery & order status":
        body = (
            "Thank you for checking in. We can help review your order status. "
            "Please provide your order reference through an approved secure channel so our team can verify the latest update."
        )
    elif triage.intent == "Vehicle availability":
        body = (
            "Thank you for your interest. Vehicle availability can change, so our team will verify the latest inventory "
            "before confirming. Please share the model and configuration you are interested in."
        )
    elif triage.intent == "Appointment request":
        body = (
            "Thank you for reaching out. We would be happy to help coordinate an appointment. "
            "Please share your preferred day and time window, and our team will confirm availability."
        )
    else:
        body = (
            "Thank you for contacting our team. We have received your message and will review it. "
            "If you can share any relevant reference number or additional context through an approved secure channel, "
            "that will help us route your request."
        )
    return f"{greeting}\n\n{body}\n\nBest regards,\nCustomer Support Team"


def result_as_dict(result: TriageResult) -> dict:
    """Return a JSON-friendly representation for logs and exports."""
    payload = asdict(result)
    payload["reasons"] = list(result.reasons)
    return payload
