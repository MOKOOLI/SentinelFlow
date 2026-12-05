from types import SimpleNamespace

from sentinelflow.engine import Ticket, classify_ticket
from sentinelflow.llm_assist import generate_assisted_draft


class FakeCompletions:
    def __init__(self, content):
        self.content = content
        self.kwargs = None

    def create(self, **kwargs):
        self.kwargs = kwargs
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=self.content))])


class FakeClient:
    def __init__(self, content):
        self.chat = SimpleNamespace(completions=FakeCompletions(content))


def ticket(message="Can I book a service appointment?"):
    return Ticket("T-1", "Alex", "Email", "Customer request", message)


def test_no_api_key_uses_rules_engine_without_crashing():
    item = ticket()
    result = generate_assisted_draft(item, classify_ticket(item), api_key=None)
    assert result.source == "rules-based"
    assert "OPENAI_API_KEY" in result.warning
    assert result.text


def test_valid_model_draft_is_returned_for_human_review():
    item = ticket()
    client = FakeClient('{"response_draft":"Hello Alex, our team can help coordinate your service appointment. Please share a preferred time window."}')
    result = generate_assisted_draft(item, classify_ticket(item), api_key="test-key", client=client)
    assert result.source.startswith("AI-assisted")
    assert "preferred time window" in result.text
    assert client.chat.completions.kwargs["response_format"] == {"type": "json_object"}


def test_model_failure_falls_back_to_deterministic_draft():
    item = ticket()
    class BrokenCompletions:
        def create(self, **kwargs):
            raise RuntimeError("provider unavailable")
    client = SimpleNamespace(chat=SimpleNamespace(completions=BrokenCompletions()))
    result = generate_assisted_draft(item, classify_ticket(item), api_key="test-key", client=client)
    assert result.source == "rules-based fallback"
    assert "RuntimeError" in result.warning


def test_critical_case_rejects_model_draft_without_safety_guidance():
    item = ticket("There is smoke and I think the vehicle is unsafe")
    client = FakeClient('{"response_draft":"Hello, we will look into it."}')
    result = generate_assisted_draft(item, classify_ticket(item), api_key="test-key", client=client)
    assert result.source == "rules-based fallback"
    assert "stop using" in result.text.lower()
