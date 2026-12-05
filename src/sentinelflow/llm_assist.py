"""Optional LLM-assisted response drafting.

The deterministic triage engine remains the source of truth for priority and safety.
The LLM can only propose an editable draft; it cannot approve, send, or downgrade a case.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from sentinelflow.engine import Ticket, TriageResult, draft_response


@dataclass(frozen=True)
class DraftResult:
    text: str
    source: str
    warning: str | None = None


def generate_assisted_draft(
    ticket: Ticket,
    triage: TriageResult,
    api_key: str | None,
    model: str = "gpt-4.1-mini",
    client=None,
) -> DraftResult:
    """Generate a grounded draft, or return the deterministic fallback."""
    fallback = draft_response(ticket, triage)
    if not api_key and client is None:
        return DraftResult(fallback, "rules-based", "OPENAI_API_KEY is not configured; using the local draft.")

    try:
        if client is None:
            from openai import OpenAI
            client = OpenAI(api_key=api_key)

        payload = {
            "ticket": {"subject": ticket.subject, "message": ticket.message, "customer_name": ticket.customer},
            "deterministic_triage": {
                "intent": triage.intent,
                "priority": triage.priority,
                "sentiment": triage.sentiment,
                "reasons": list(triage.reasons),
                "recommended_action": triage.recommended_action,
            },
        }
        response = client.chat.completions.create(
            model=model,
            temperature=0.2,
            response_format={"type": "json_object"},
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You draft concise, empathetic customer-support replies. "
                        "Return a JSON object with exactly one string field: response_draft. "
                        "Use only facts in the supplied ticket and triage. Never invent policies, "
                        "prices, stock, appointment availability, refunds, timelines, or account facts. "
                        "Do not request passwords, full payment-card numbers, or sensitive identity data. "
                        "For safety concerns, do not troubleshoot; advise the customer to stop using "
                        "a potentially unsafe vehicle and seek appropriate emergency or roadside help "
                        "if there is immediate danger. State that a human team member will review. "
                        "The draft is for human review and must not claim that an action has already happened."
                    ),
                },
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        )
        content = response.choices[0].message.content
        parsed = json.loads(content or "{}")
        draft = parsed.get("response_draft")
        if not isinstance(draft, str) or not draft.strip() or len(draft) > 5000:
            raise ValueError("The model returned an invalid response_draft.")
        if triage.priority == "Critical":
            required_safety = ("stop using", "human")
            if not all(term in draft.lower() for term in required_safety):
                raise ValueError("The model draft did not preserve the required safety guidance.")
        return DraftResult(draft.strip(), f"AI-assisted · {model}")
    except Exception as exc:
        return DraftResult(
            fallback,
            "rules-based fallback",
            f"AI draft unavailable ({type(exc).__name__}); using the local draft instead.",
        )
