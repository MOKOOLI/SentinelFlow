from sentinelflow.agents import run_agent_workflow, workflow_as_dict
from sentinelflow.engine import Ticket


def make_ticket(ticket_id="T-AGENT-01", subject="Brake failure", message="Smoke from brakes, vehicle feels unsafe"):
    return Ticket(
        ticket_id=ticket_id,
        customer="Demo Customer",
        channel="Email",
        subject=subject,
        message=message,
    )


def test_workflow_runs_all_five_auditable_stages():
    result = run_agent_workflow(make_ticket())
    assert [step.agent for step in result.steps] == [
        "Intake Agent",
        "Triage Agent",
        "Knowledge Agent",
        "Response Agent",
        "Safety & Governance Agent",
    ]
    assert result.priority == "Critical"
    assert result.policy_id == "DEMO-SAF-001"


def test_workflow_never_allows_automatic_sending():
    result = run_agent_workflow(make_ticket())
    assert result.human_review_required is True
    assert result.can_send_automatically is False
    assert any("Safety-related" in reason for reason in result.review_reasons)


def test_workflow_abstains_when_no_policy_matches():
    result = run_agent_workflow(make_ticket(subject="Weekend opening hours", message="What time do you open?"))
    assert result.policy_id is None
    assert result.steps[2].status == "abstained"
    assert "No sufficiently relevant" in result.steps[2].summary


def test_workflow_flags_sensitive_data_requests():
    result = run_agent_workflow(make_ticket(subject="Account help", message="I can send my password and bank account number"))
    assert "Potentially sensitive information mentioned" in result.risk_flags


def test_workflow_is_serializable_for_audit():
    payload = workflow_as_dict(run_agent_workflow(make_ticket()))
    assert payload["ticket_id"] == "T-AGENT-01"
    assert payload["steps"][-1]["output"]["can_send_automatically"] is False
