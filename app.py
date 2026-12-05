from __future__ import annotations

import html
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.engine import Ticket, classify_ticket, draft_response  # noqa: E402
from sentinelflow.validation import validate_ticket_frame  # noqa: E402
from sentinelflow.llm_assist import generate_assisted_draft  # noqa: E402
from sentinelflow.evaluation import evaluate_dataset  # noqa: E402
from sentinelflow.knowledge import build_policy_context, retrieve_policy  # noqa: E402
from sentinelflow.sla import build_sla_rows  # noqa: E402
from sentinelflow.agents import run_agent_workflow  # noqa: E402
from sentinelflow.agent_evaluation import evaluate_agent_workflow  # noqa: E402
from sentinelflow.business_case import estimate_capacity_hours  # noqa: E402
from sentinelflow.observability import (  # noqa: E402
    make_replay_snapshot, run_observed_workflow, ticket_from_snapshot,
)
from sentinelflow.persistence import database_status, list_recent_runs  # noqa: E402
from sentinelflow.readiness import build_readiness_report  # noqa: E402
from sentinelflow.integrity import build_hash_chain, verify_hash_chain  # noqa: E402
from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.tenant_directory import list_tenant_options  # noqa: E402

st.set_page_config(
    page_title="SentinelFlow | AI Support Operations",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');
    :root { --ink:#e8eef7; --muted:#91a2b8; --panel:#111d2c; --line:#24364b; --teal:#42d6c5; }
    html, body, [class*="css"] { font-family:'DM Sans',sans-serif; }
    .stApp { background: radial-gradient(ellipse at 12% 0%, #183247 0%, #0a1421 45%, #08111c 100%); color:var(--ink); }
    [data-testid="stSidebar"] { background:#0b1725; border-right:1px solid #203247; }
    [data-testid="stHeader"] { background:rgba(8,17,28,.75); }
    h1,h2,h3 { font-family:'Space Grotesk',sans-serif !important; letter-spacing:-.035em; color:#f2f7fc; }
    .hero { padding:24px 28px; border:1px solid #29465b; border-radius:20px; background:linear-gradient(115deg,rgba(22,52,70,.95),rgba(15,30,47,.88)); margin-bottom:22px; box-shadow:0 18px 60px rgba(0,0,0,.18); }
    .eyebrow { color:#55dfcf; text-transform:uppercase; letter-spacing:.16em; font-size:11px; font-weight:700; }
    .hero-title { font-family:'Space Grotesk',sans-serif; font-size:34px; font-weight:700; line-height:1.12; margin:7px 0 8px; color:#f4f8fc; }
    .hero-sub { color:#a9bbcc; font-size:14px; max-width:760px; }
    .metric { border:1px solid #263b50; border-radius:15px; background:linear-gradient(145deg,#142438,#101c2b); padding:16px 18px; min-height:104px; }
    .metric-label { color:#8fa4b9; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:.08em; }
    .metric-value { color:#f4f8fc; font-family:'Space Grotesk',sans-serif; font-size:29px; font-weight:700; margin-top:8px; }
    .metric-note { color:#6fdccf; font-size:11px; margin-top:2px; }
    .ticket-card { background:#101e2d; border:1px solid #263a4f; border-radius:14px; padding:14px 16px; margin:7px 0; }
    .muted { color:#91a4b8; font-size:12px; }
    .pill { display:inline-block; padding:4px 9px; border-radius:99px; font-size:10px; font-weight:700; letter-spacing:.04em; background:#203449; color:#b9cbdc; }
    .pill-critical { background:#552a32; color:#ffb7bd; }
    .pill-high { background:#563d24; color:#ffd18c; }
    .pill-normal { background:#183e40; color:#8de8d9; }
    .section-kicker { color:#57d8ca; font-size:11px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; margin-bottom:5px; }
    div[data-testid="stTabs"] button { color:#9db0c4; }
    div[data-testid="stTabs"] button[aria-selected="true"] { color:#5ce0d0; border-bottom-color:#5ce0d0; }
    .stButton>button { border-radius:10px; border:1px solid #31556a; background:#153b4b; color:#eaf8f7; font-weight:700; }
    .stButton>button:hover { border-color:#58ddcf; color:white; background:#1b4b58; }
    .stTextArea textarea, .stTextInput input, [data-baseweb="select"] > div { background:#0d1a29 !important; color:#e8eef7 !important; border-color:#2a4056 !important; }
    [data-testid="stDataFrame"] { border:1px solid #253a4e; border-radius:12px; overflow:hidden; }
    .footer { color:#657c92; font-size:11px; padding:20px 0 5px; border-top:1px solid #1c3044; margin-top:30px; }
    </style>
    """,
    unsafe_allow_html=True,
)


# Optional OIDC login gate. Without credentials, this remains a synthetic demo.
try:
    _app_secrets = st.secrets
except Exception:
    _app_secrets = {}

OIDC_ENABLED = oidc_configured(_app_secrets)
if OIDC_ENABLED:
    if not st.user.is_logged_in:
        st.markdown(
            """
            <div class="hero">
              <div class="eyebrow">SECURE WORKSPACE ACCESS</div>
              <div class="hero-title">Sign in to SentinelFlow</div>
              <div class="hero-sub">Authenticate with your organization's identity provider to continue.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.button("Continue with secure sign-in", on_click=st.login, type="primary")
        st.caption("Protected by OpenID Connect. No password is stored by SentinelFlow.")
        st.stop()

    try:
        _identity = validate_identity_claims(st.user.to_dict())
    except (TypeError, ValueError):
        st.error("Your sign-in session could not be validated. Please sign in again.")
        st.button("Sign out", on_click=st.logout)
        st.stop()

    st.sidebar.success(
        f"Signed in · {_identity.display_name or _identity.email or 'Verified user'}"
    )
    st.sidebar.button("Sign out", on_click=st.logout, use_container_width=True)
    st.sidebar.caption("Identity verified · Tenant membership is a separate authorization step")
else:
    st.sidebar.info("Public synthetic demo · OIDC is not configured")


# For authenticated users, require an existing active organization membership.
# The tenant selector is discovery only; protected queries must establish RLS
# context again in the same transaction in which those queries execute.
if OIDC_ENABLED:
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        st.error("Organization access is temporarily unavailable. Please contact your administrator.")
        st.stop()
    try:
        import psycopg

        with psycopg.connect(database_url, connect_timeout=5) as conn:
            _tenant_options = list_tenant_options(
                conn, verified_idp_subject=_identity.subject
            )
    except TenantContextError:
        st.warning("Your verified identity is not yet linked to an organization.")
        st.info("If you are creating the first workspace, complete organization setup. Otherwise ask your administrator for an invitation.")
        st.page_link("pages/9_Create_Organization.py", label="Create your organization", icon=":material/add_business:")
        st.stop()
    except Exception:
        st.error("We could not verify your organization access. Please try again later.")
        st.stop()

    if not _tenant_options:
        st.warning("No active organization membership was found for this account.")
        st.page_link("pages/9_Create_Organization.py", label="Create your organization", icon=":material/add_business:")
        st.stop()

    _tenant_by_id = {item.tenant_id: item for item in _tenant_options}
    _selected_tenant_id = st.sidebar.selectbox(
        "ORGANIZATION",
        list(_tenant_by_id),
        format_func=lambda tenant_id: (
            f"{_tenant_by_id[tenant_id].display_name} · "
            f"{_tenant_by_id[tenant_id].role.value.upper()}"
        ),
        key="sentinelflow_selected_tenant",
    )
    _selected_tenant = _tenant_by_id[_selected_tenant_id]
    try:
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            _active_tenant_context = load_tenant_context(
                conn,
                verified_idp_subject=_identity.subject,
                tenant_id=_selected_tenant.tenant_id,
            )
    except TenantContextError:
        st.error("Your organization membership could not be verified. Access has been blocked.")
        st.stop()
    except Exception:
        st.error("Organization authorization is temporarily unavailable. Access has been blocked.")
        st.stop()

    st.sidebar.success(f"Organization verified · {_selected_tenant.display_name}")
    st.sidebar.caption(f"Role: {_active_tenant_context.role.value.title()}")
    st.info(
        "Organization access verified. This pilot workspace still uses synthetic demo tickets; "
        "tenant-owned customer records are not connected yet."
    )


def load_demo() -> pd.DataFrame:
    return pd.read_csv(ROOT / "data" / "demo_tickets.csv").fillna("")


def demo_sla_timestamps(frame: pd.DataFrame) -> dict[str, str]:
    """Generate clearly synthetic, session-relative timestamps for bundled demo rows."""
    now = datetime.now(timezone.utc)
    age_minutes = [25, 210, 90, 120, 0, 1800, 80]
    return {
        str(row["ticket_id"]): (now - timedelta(minutes=age_minutes[index % len(age_minutes)])).isoformat()
        for index, (_, row) in enumerate(frame.iterrows())
    }


def imported_sla_timestamps(frame: pd.DataFrame) -> dict[str, str]:
    """Use only supplied timestamps; missing values remain unknown."""
    if "received_at_utc" not in frame.columns:
        return {str(row["ticket_id"]): "" for _, row in frame.iterrows()}
    return {
        str(row["ticket_id"]): str(row.get("received_at_utc", "")).strip()
        for _, row in frame.iterrows()
    }


def to_tickets(frame: pd.DataFrame) -> list[Ticket]:
    frame = validate_ticket_frame(frame)
    tickets = []
    for _, row in frame.iterrows():
        tickets.append(
            Ticket(
                ticket_id=str(row["ticket_id"]),
                customer=str(row["customer"]),
                channel=str(row["channel"]),
                subject=str(row["subject"]),
                message=str(row["message"]),
                status=str(row.get("status", "Open")),
            )
        )
    return tickets


def metric(label: str, value: str, note: str) -> None:
    st.markdown(
        f'<div class="metric"><div class="metric-label">{label}</div>'
        f'<div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>',
        unsafe_allow_html=True,
    )


if "tickets" not in st.session_state:
    initial_frame = load_demo()
    st.session_state.tickets = to_tickets(initial_frame)
    st.session_state.sla_received_at = demo_sla_timestamps(initial_frame)
if "sla_received_at" not in st.session_state:
    st.session_state.sla_received_at = {}
if "decisions" not in st.session_state:
    st.session_state.decisions = {}
if "audit" not in st.session_state:
    st.session_state.audit = []
if "llm_drafts" not in st.session_state:
    st.session_state.llm_drafts = {}
if "edited_drafts" not in st.session_state:
    st.session_state.edited_drafts = {}
if "agent_runs" not in st.session_state:
    st.session_state.agent_runs = {}
if "agent_run_records" not in st.session_state:
    st.session_state.agent_run_records = []
if "agent_run_snapshots" not in st.session_state:
    st.session_state.agent_run_snapshots = {}

with st.sidebar:
    st.markdown("## ◈ SentinelFlow")
    st.caption("AI SUPPORT OPERATIONS")
    st.markdown("---")
    page = st.radio("WORKSPACE", ["Executive overview", "Enterprise pilot", "Command center", "SLA command center", "Queue & review", "Knowledge base", "Agent orchestration", "Agent evaluation", "Agent observability", "Integration readiness", "Audit integrity", "Automation insights", "Triage evaluation"], label_visibility="visible")
    st.markdown("---")
    st.markdown("**Workspace status**")
    st.markdown('<span class="pill pill-normal">DEMO ENVIRONMENT</span>', unsafe_allow_html=True)
    st.caption("Synthetic sample data · Session-only decisions")
    st.markdown("---")
    if st.button("↻ Reset demo workspace", use_container_width=True):
        reset_frame = load_demo()
        st.session_state.tickets = to_tickets(reset_frame)
        st.session_state.sla_received_at = demo_sla_timestamps(reset_frame)
        st.session_state.decisions = {}
        st.session_state.audit = []
        st.session_state.edited_drafts = {}
        st.session_state.llm_drafts = {}
        st.session_state.agent_runs = {}
        st.session_state.agent_run_records = []
        st.session_state.agent_run_snapshots = {}
        st.rerun()
    st.caption("SentinelFlow · Portfolio MVP")

tickets: list[Ticket] = st.session_state.tickets
triages = {t.ticket_id: classify_ticket(t) for t in tickets}
critical = sum(1 for x in triages.values() if x.priority == "Critical")
high = sum(1 for x in triages.values() if x.priority == "High")
open_count = sum(1 for t in tickets if st.session_state.decisions.get(t.ticket_id, "Open") == "Open")
reviewed = len(st.session_state.decisions)

st.markdown(
    """
    <div class="hero">
      <div class="eyebrow">CUSTOMER EXPERIENCE INTELLIGENCE · LIVE WORKSPACE</div>
      <div class="hero-title">Turn every customer message<br>into a clear next action.</div>
      <div class="hero-sub">A human-in-the-loop support command center for intelligent triage, safer response drafting, and operational visibility.</div>
    </div>
    """,
    unsafe_allow_html=True,
)

if page == "Executive overview":
    st.markdown("## Executive overview")
    st.caption("A hiring-manager view of the product: business problem, workflow design, controls, and measurable evaluation surfaces.")
    st.markdown(
        """
        <div class="hero">
          <div class="eyebrow">AI AUTOMATION · CUSTOMER OPERATIONS · HUMAN GOVERNANCE</div>
          <div class="hero-title">From unstructured support<br>messages to controlled action.</div>
          <div class="hero-sub">SentinelFlow demonstrates how an AI-assisted support operation can classify demand, surface risk, retrieve grounded guidance, prepare a response, and keep a human accountable for the final decision.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    eval_path = ROOT / "data" / "agent_evaluation_cases.csv"
    try:
        evaluation_case_count = len(pd.read_csv(eval_path))
    except (FileNotFoundError, pd.errors.ParserError):
        evaluation_case_count = 0

    k1, k2, k3, k4 = st.columns(4)
    with k1: metric("Demo tickets", str(len(tickets)), "Synthetic queue loaded in this session")
    with k2: metric("Critical signals", str(critical), "Current queue · requires human review")
    with k3: metric("Evaluation cases", str(evaluation_case_count), "Synthetic regression scenarios")
    with k4: metric("Workflow stages", "5", "Intake → triage → knowledge → response → governance")

    st.markdown("### How the operating model works")
    stages = [
        ("01", "Intake", "Normalize incoming ticket fields and retain source context"),
        ("02", "Triage", "Classify intent, priority, sentiment, and explainable reasons"),
        ("03", "Knowledge", "Retrieve a cited demo policy or abstain when evidence is weak"),
        ("04", "Response", "Prepare an editable local or optional LLM-assisted draft"),
        ("05", "Safety & governance", "Flag risks and enforce mandatory human approval"),
    ]
    stage_cols = st.columns(5)
    for col, (number, name, description) in zip(stage_cols, stages):
        with col:
            st.markdown(
                f'<div class="ticket-card" style="min-height:180px"><div class="section-kicker">STAGE {number}</div><h3 style="margin:5px 0">{name}</h3><div class="muted">{description}</div></div>',
                unsafe_allow_html=True,
            )

    left, right = st.columns([1.1, 0.9])
    with left:
        st.markdown("### Business value drivers")
        st.markdown(
            """
            <div class="ticket-card"><div class="section-kicker">AGENT PRODUCTIVITY</div><b>Less repetitive handling</b><div class="muted">Structured triage and editable first drafts can reduce repetitive classification and composition work.</div></div>
            <div class="ticket-card"><div class="section-kicker">SERVICE CONSISTENCY</div><b>More repeatable decisions</b><div class="muted">Shared rules, cited knowledge, explicit abstention, and evaluation cases make workflow behaviour easier to inspect.</div></div>
            <div class="ticket-card"><div class="section-kicker">RISK MANAGEMENT</div><b>Human control at consequential steps</b><div class="muted">Safety signals are escalated; the workflow cannot send a customer message automatically.</div></div>
            """,
            unsafe_allow_html=True,
        )
    with right:
        st.markdown("### Governance by design")
        metric("Automatic sending", "Disabled", "Human approval remains mandatory")
        st.markdown("")
        metric("Policy fallback", "Abstain", "No sufficiently relevant source → no invented policy")
        st.markdown("")
        metric("Audit & replay", "Durable metadata", "Neon-backed when configured; replay snapshots remain session-only")

    st.markdown("### Business impact scenario")
    st.caption("Illustrative planning calculator — these are editable assumptions, not measured SentinelFlow results or a customer case study.")
    c1, c2, c3 = st.columns(3)
    with c1:
        daily_volume = st.number_input("Tickets per workday", min_value=1, max_value=100000, value=120, step=10, key="impact_daily_volume")
    with c2:
        minutes_released = st.number_input("Potential minutes released per ticket", min_value=0.0, max_value=120.0, value=2.0, step=0.5, key="impact_minutes")
    with c3:
        eligible_share = st.slider("Share of tickets eligible for assistance", min_value=0, max_value=100, value=60, step=5, key="impact_eligible_share")
    workdays = st.number_input("Workdays per year", min_value=1, max_value=366, value=250, step=5, key="impact_workdays")
    estimated_hours = estimate_capacity_hours(daily_volume, workdays, minutes_released, eligible_share)
    metric("Potential annual agent capacity released", f"{estimated_hours:,.0f} hours", "Scenario output only · validate with a controlled pilot")
    st.caption("Formula: daily ticket volume × workdays × potential minutes released × eligible share ÷ 60. A real business case requires baseline measurement, quality checks, and an A/B or phased pilot.")

    st.markdown("### Cross-industry applicability")
    st.caption("Reusable workflow patterns — illustrative adaptation paths, not integrations or validated deployments in these sectors.")
    industry_matrix = pd.DataFrame([
        {"Industry": "Automotive & mobility", "Example workflow": "Vehicle safety escalation, service requests, appointment routing", "Control emphasis": "Safety-first escalation; no vehicle control actions"},
        {"Industry": "Retail & e-commerce", "Example workflow": "Order status, returns, delivery issues, refund-policy guidance", "Control emphasis": "Verified order context; approval for financial adjustments"},
        {"Industry": "SaaS & IT services", "Example workflow": "Access requests, incident intake, technical issue routing", "Control emphasis": "Identity verification; privileged-action approval"},
        {"Industry": "Financial services", "Example workflow": "Account-support routing, billing questions, suspected-fraud escalation", "Control emphasis": "No financial advice or transaction execution; specialist review"},
        {"Industry": "Healthcare administration", "Example workflow": "Appointment and administrative inquiries, service navigation", "Control emphasis": "No diagnosis or treatment decisions; privacy and clinical handoff"},
    ])
    st.dataframe(industry_matrix, use_container_width=True, hide_index=True)
    st.caption("The transferable asset is the governed workflow pattern. Each industry requires its own approved policies, integrations, access model, privacy review, and domain-specific evaluation set.")

    st.markdown("### How success would be measured in a pilot")
    measurement = pd.DataFrame([
        {"Dimension": "Efficiency", "Candidate KPI": "Median handling time; first-response time; agent minutes per resolved ticket"},
        {"Dimension": "Quality", "Candidate KPI": "Resolution quality; reopen rate; human edit/override rate"},
        {"Dimension": "Routing", "Candidate KPI": "Escalation precision and recall; critical-case miss rate"},
        {"Dimension": "Knowledge", "Candidate KPI": "Grounded-answer coverage; abstention rate; unsupported-claim rate"},
        {"Dimension": "Operations", "Candidate KPI": "SLA adherence; queue age; cost per resolution"},
        {"Dimension": "Safety", "Candidate KPI": "Policy violations; privacy incidents; unauthorized-action attempts"},
    ])
    st.dataframe(measurement, use_container_width=True, hide_index=True)
    st.caption("Set a baseline first, define metric owners and guardrails, then compare a controlled pilot cohort. Do not optimize speed at the expense of safety or resolution quality.")

    st.markdown("### What this portfolio demonstrates")
    proof = pd.DataFrame([
        {"Employer question": "Can you design an end-to-end AI workflow?", "Evidence in SentinelFlow": "Five-stage orchestration with structured outputs and traceable decisions"},
        {"Employer question": "Can you evaluate quality rather than just demo AI?", "Evidence in SentinelFlow": "Synthetic labelled regression suites, safety/privacy checks, abstention and governance metrics"},
        {"Employer question": "Can you manage operational risk?", "Evidence in SentinelFlow": "Mandatory human gate, safe fallback, policy citations, input validation and failure capture"},
        {"Employer question": "Can you think beyond a prototype?", "Evidence in SentinelFlow": "SLA visibility, run history, replay, exportable operational evidence and documented production gaps"},
    ])
    st.dataframe(proof, use_container_width=True, hide_index=True)

    st.markdown("### Honest implementation boundary")
    st.info("This is a working portfolio MVP using synthetic data. Triage and policy retrieval are deterministic; only response drafting can optionally call an LLM. Neon stores privacy-minimized workflow metadata when configured; replay snapshots remain session-only. Authentication, verified tenant isolation, CRM/messaging integrations, and a production SLA contract are not implemented. No real customer messages are sent.")
    st.markdown("**Suggested live walkthrough:** start with the queue → inspect a critical safety ticket → review its cited/abstained knowledge result → run the five-stage workflow → inspect evaluation → open observability and replay.")
    
elif page == "Enterprise pilot":
    st.markdown("## Enterprise pilot readiness")
    st.caption("Durable operational metadata is stored in Neon when configured. This page deliberately excludes customer message content and response drafts.")
    status = database_status()
    c1, c2, c3 = st.columns(3)
    with c1:
        metric("Database", "Connected" if status["available"] else ("Not configured" if not status["configured"] else "Unavailable"), "Neon PostgreSQL · Frankfurt")
    with c2:
        metric("Workspace scope", status["workspace_id"], "Server-side deployment setting")
    with c3:
        persisted = list_recent_runs(limit=100) if status["available"] else []
        metric("Persisted runs", str(len(persisted)), "Latest 100 records in this workspace")
    if status["available"]:
        st.success("Neon connection verified. New workflow runs are written as privacy-minimized operational metadata.")
        if persisted:
            view = pd.DataFrame(persisted)
            st.dataframe(view, use_container_width=True, hide_index=True)
            st.download_button(
                "↓ Export persisted audit metadata (CSV)",
                data=view.to_csv(index=False).encode("utf-8"),
                file_name="sentinelflow-persisted-audit.csv",
                mime="text/csv",
            )
        else:
            st.info("No persisted workflow runs yet. Run a workflow from Agent orchestration to create the first record.")
    elif not status["configured"]:
        st.warning("DATABASE_URL is not configured. Workflow execution remains available, but run history is session-only.")
    else:
        st.error(f"Neon is configured but currently unavailable ({status.get('error_type', 'connection error')}). Workflow execution continues with session-only history.")
    st.markdown("### What is stored")
    st.markdown("- Hashed ticket reference, workflow run ID, timestamps, duration, status, stage names/statuses, priority and intent labels, policy ID, governance flags, and output fingerprint.\n- No raw ticket subject/message, customer name, response draft, or stage summary.")
    st.markdown("### Enterprise controls still required")
    st.warning("This portfolio workspace key is deployment-scoped, not user authentication. OIDC/SSO, server-side RBAC, verified tenant identity, database row-level security, retention/deletion controls, and a security review are still required before real customer data or multi-tenant pilots.")
    st.markdown("### Integration pilot")
    st.markdown("Provider-neutral connector contracts and sandbox fixtures are the next step. No CRM, email, WhatsApp, webhook receiver, or outbound customer message is enabled in this build.")

elif page == "Command center":
    cols = st.columns(4)
    with cols[0]: metric("Open tickets", str(open_count), "Awaiting a review decision")
    with cols[1]: metric("Critical", str(critical), "Safety-first escalation")
    with cols[2]: metric("High priority", str(high), "Needs timely agent attention")
    with cols[3]: metric("Reviewed", str(reviewed), "Session decisions recorded")

    left, right = st.columns([1.25, 1])
    with left:
        st.markdown("### Priority distribution")
        dist = pd.Series([triages[t.ticket_id].priority for t in tickets]).value_counts().reindex(["Critical", "High", "Normal"], fill_value=0)
        st.bar_chart(dist, color="#42d6c5", height=230)
    with right:
        st.markdown("### Recommended operating posture")
        st.markdown(
            f"""
            <div class="ticket-card">
              <div class="section-kicker">SAFETY FIRST</div>
              <h3 style="margin:0 0 5px">{critical} critical case(s)</h3>
              <div class="muted">Safety-related language is routed for immediate human review. Automated troubleshooting is intentionally disabled.</div>
            </div>
            <div class="ticket-card">
              <div class="section-kicker">HUMAN CONTROL</div>
              <h3 style="margin:0 0 5px">{open_count} open case(s)</h3>
              <div class="muted">Drafts remain editable. Review decisions are local to this demo session; no external messages are sent.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("### Latest support queue")
    rows = []
    for t in tickets:
        tr = triages[t.ticket_id]
        rows.append({"Ticket": t.ticket_id, "Customer": t.customer, "Subject": t.subject, "Intent": tr.intent, "Priority": tr.priority, "Sentiment": tr.sentiment, "Status": st.session_state.decisions.get(t.ticket_id, "Open")})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

elif page == "SLA command center":
    st.markdown("### SLA command center")
    st.caption("Illustrative first-response targets for the synthetic demo queue. These are not contractual service commitments.")
    now_utc = datetime.now(timezone.utc)
    sla_input = []
    for ticket in tickets:
        triage = triages[ticket.ticket_id]
        sla_input.append({
            "ticket_id": ticket.ticket_id,
            "customer": ticket.customer,
            "subject": ticket.subject,
            "priority": triage.priority,
            "received_at_utc": st.session_state.sla_received_at.get(ticket.ticket_id, ""),
            "decision": st.session_state.decisions.get(ticket.ticket_id, "Open"),
        })
    sla_rows = build_sla_rows(sla_input, now=now_utc)
    breached = sum(row["status"] == "Breached" for row in sla_rows)
    at_risk = sum(row["status"] == "At risk" for row in sla_rows)
    on_track = sum(row["status"] == "On track" for row in sla_rows)
    unknown = sum(row["status"] == "Unknown" for row in sla_rows)
    k1, k2, k3, k4 = st.columns(4)
    with k1: metric("SLA breached", str(breached), "Past illustrative response target")
    with k2: metric("At risk", str(at_risk), "Within the warning window")
    with k3: metric("On track", str(on_track), "Time remains")
    with k4: metric("Unknown", str(unknown), "Timestamp unavailable or invalid")

    st.markdown("#### Response targets")
    st.dataframe(pd.DataFrame([
        {"Priority": "Critical", "First response target": "1 hour"},
        {"Priority": "High", "First response target": "4 hours"},
        {"Priority": "Normal", "First response target": "24 hours"},
    ]), use_container_width=True, hide_index=True)
    st.caption("Targets are demo assumptions only. Configure approved business hours, holidays, pause rules, and contractual targets before any operational use.")

    status_counts = pd.Series(
        [row["status"] for row in sla_rows]
    ).value_counts().reindex(["Breached", "At risk", "On track", "Unknown"], fill_value=0)
    left, right = st.columns([1, 1.2])
    with left:
        st.markdown("#### Queue health")
        st.bar_chart(status_counts, color="#42d6c5", height=230)
    with right:
        st.markdown("#### Escalation guidance")
        if breached:
            st.error(f"{breached} ticket(s) are beyond the illustrative response target. Review the oldest breached cases first.")
        elif at_risk:
            st.warning(f"{at_risk} ticket(s) are approaching the illustrative response deadline.")
        else:
            st.success("No timestamped ticket is currently breached or in the warning window.")
        if unknown:
            st.info(f"{unknown} ticket(s) have no valid received_at_utc value. Their SLA state is unknown, not assumed on time.")

    st.markdown("#### Prioritized SLA queue")
    display_rows = []
    for row in sla_rows:
        received = row["received_at_utc"]
        due = row["due_at_utc"]
        remaining = row["remaining_minutes"]
        display_rows.append({
            "Ticket": row["ticket_id"],
            "Customer": row["customer"],
            "Subject": row["subject"],
            "Priority": row["priority"],
            "SLA state": row["status"],
            "Received (UTC)": received.strftime("%Y-%m-%d %H:%M") if received else "Unknown",
            "Target": f"{row['target_hours']}h" if row["target_hours"] else "—",
            "Time remaining": (f"{remaining:.0f} min" if remaining >= 0 else f"{abs(remaining):.0f} min overdue") if remaining is not None else "Unknown",
            "Due (UTC)": due.strftime("%Y-%m-%d %H:%M") if due else "Unknown",
            "Review decision": row["decision"],
        })
    st.dataframe(pd.DataFrame(display_rows), use_container_width=True, hide_index=True)
    st.caption(f"Calculated at {now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}. Demo timestamps are generated at session load; imported tickets require an explicit timezone-aware received_at_utc column.")
    export = pd.DataFrame(display_rows).to_csv(index=False).encode("utf-8")
    st.download_button("↓ Export SLA queue (CSV)", data=export, file_name="sentinelflow-sla-queue.csv", mime="text/csv")

elif page == "Queue & review":
    st.markdown("### Ticket review desk")
    st.caption("Select a ticket to inspect the reasoning, edit the response, and record a human decision.")
    with st.expander("＋ Import a ticket CSV", expanded=False):
        st.write("Required columns: ticket_id, customer, channel, subject, message. Optional: status.")
        uploaded = st.file_uploader("Upload CSV", type=["csv"], key="ticket_csv")
        if uploaded is not None:
            try:
                if uploaded.size > 5 * 1024 * 1024:
                    raise ValueError("CSV exceeds the 5 MB demo upload limit.")
                imported = pd.read_csv(uploaded, dtype=str, keep_default_na=False)
                new_tickets = to_tickets(imported)
                if st.button("Load uploaded queue"):
                    st.session_state.tickets = new_tickets
                    st.session_state.sla_received_at = imported_sla_timestamps(imported)
                    st.session_state.decisions = {}
                    st.session_state.audit = []
                    st.session_state.llm_drafts = {}
                    st.session_state.edited_drafts = {}
                    st.rerun()
            except Exception as exc:
                st.error(f"Could not load CSV: {exc}")

    ticket_ids = [t.ticket_id for t in tickets]
    selected_id = st.selectbox("Select ticket", ticket_ids)
    selected = next(t for t in tickets if t.ticket_id == selected_id)
    result = triages[selected_id]
    draft = st.session_state.edited_drafts.get(selected_id, draft_response(selected, result))
    policy_match = retrieve_policy(selected.subject, selected.message)

    detail, recommendation = st.columns([1.05, 1])
    with detail:
        st.markdown("#### Customer message")
        st.markdown(
            f'<div class="ticket-card"><div class="muted">{html.escape(selected.ticket_id)} · {html.escape(selected.channel)} · {html.escape(selected.customer)}</div>'
            f'<h3 style="margin:8px 0">{html.escape(selected.subject)}</h3><div style="color:#d5e0eb;line-height:1.6">{html.escape(selected.message)}</div></div>',
            unsafe_allow_html=True,
        )
        st.markdown("#### Triage assessment")
        priority_class = "pill-critical" if result.priority == "Critical" else ("pill-high" if result.priority == "High" else "pill-normal")
        st.markdown(f'<span class="pill {priority_class}">{result.priority.upper()}</span> &nbsp; <span class="pill">{result.intent}</span> &nbsp; <span class="pill">{result.sentiment}</span>', unsafe_allow_html=True)
        st.caption(f"Heuristic confidence indicator: {result.confidence:.0%} · Not a calibrated ML probability")
        for reason in result.reasons:
            st.markdown(f"- {reason}")
        st.info(result.recommended_action)
    with recommendation:
        st.markdown("#### Suggested response")
        with st.expander("◈ Knowledge base · policy grounding", expanded=True):
            if policy_match:
                st.success(f"Matched {policy_match['policy_id']} · {policy_match['title']}")
                st.caption(
                    f"Section: {policy_match['section']} · Keyword coverage: "
                    f"{policy_match['score']:.0%} · Matched: {', '.join(policy_match['matched_terms'])}"
                )
                st.write(policy_match["response_guidance"])
                st.caption("Synthetic demo policy. This score is keyword coverage, not semantic confidence.")
                if st.button("＋ Add cited policy guidance to draft", key=f"policy_{selected_id}", use_container_width=True):
                    base_draft = st.session_state.llm_drafts.get(selected_id, draft_response(selected, result))
                    grounded = base_draft + build_policy_context(policy_match)
                    st.session_state.llm_drafts.pop(selected_id, None)
                    st.session_state.edited_drafts[selected_id] = grounded
                    st.session_state[f"draft_{selected_id}"] = grounded
                    st.session_state.audit.append({
                        "time": datetime.now(timezone.utc).isoformat(),
                        "ticket": selected_id,
                        "decision": "Policy guidance added",
                        "note": f"Source {policy_match['policy_id']} · {policy_match['section']}",
                    })
                    st.rerun()
            else:
                st.warning("No sufficiently relevant approved demo policy was found. The assistant abstains from adding policy guidance.")
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        model_name = os.getenv("OPENAI_MODEL", "gpt-4.1-mini").strip() or "gpt-4.1-mini"
        if selected_id in st.session_state.llm_drafts:
            draft = st.session_state.llm_drafts[selected_id]
        ai_col, source_col = st.columns([1, 1])
        with ai_col:
            if st.button("✦ Generate AI-assisted draft", use_container_width=True, disabled=not bool(api_key)):
                generated = generate_assisted_draft(selected, result, api_key, model=model_name)
                st.session_state.llm_drafts[selected_id] = generated.text
                st.session_state[f"draft_{selected_id}"] = generated.text
                st.session_state.audit.append({"time": datetime.now(timezone.utc).isoformat(), "ticket": selected_id, "decision": "AI draft generated" if generated.source.startswith("AI-assisted") else "AI fallback", "note": generated.warning or generated.source})
                st.rerun()
        with source_col:
            st.caption("AI provider configured" if api_key else "AI key not configured")
        if not api_key:
            st.caption("Add OPENAI_API_KEY to deployment secrets to enable model-assisted drafting. Local drafts remain available.")
        edited = st.text_area("Editable draft · review before use", value=draft, height=260, key=f"draft_{selected_id}")
        st.caption("This is a draft only. SentinelFlow does not send messages.")
        c1, c2 = st.columns(2)
        with c1:
            if st.button("✓ Approve draft", use_container_width=True, disabled=st.session_state.decisions.get(selected_id) == "Approved"):
                st.session_state.edited_drafts[selected_id] = edited
                st.session_state.decisions[selected_id] = "Approved"
                st.session_state.audit.append({"time": datetime.now(timezone.utc).isoformat(), "ticket": selected_id, "decision": "Approved", "note": "Human reviewer approved the edited local draft."})
                st.rerun()
        with c2:
            if st.button("↗ Escalate", use_container_width=True, disabled=st.session_state.decisions.get(selected_id) == "Escalated"):
                st.session_state.edited_drafts[selected_id] = edited
                st.session_state.decisions[selected_id] = "Escalated"
                st.session_state.audit.append({"time": datetime.now(timezone.utc).isoformat(), "ticket": selected_id, "decision": "Escalated", "note": "Human reviewer escalated the ticket."})
                st.rerun()
        if st.button("Save edited draft to session", use_container_width=True):
            st.session_state.edited_drafts[selected_id] = edited
            st.session_state.audit.append({"time": datetime.now(timezone.utc).isoformat(), "ticket": selected_id, "decision": "Draft edited", "note": "Edited draft saved in the current session only."})
            st.success("Edited draft saved in this session.")

    if st.session_state.audit:
        st.markdown("#### Session audit trail")
        st.dataframe(pd.DataFrame(st.session_state.audit), use_container_width=True, hide_index=True)

elif page == "Knowledge base":
    st.markdown("### Policy knowledge base")
    st.caption("A small, explicitly synthetic policy library used to demonstrate traceable retrieval and safe abstention.")
    policy_records = pd.read_json(ROOT / "data" / "demo_knowledge_base.json")
    st.info("DEMO CONTENT ONLY · These examples are not Auto CA policies or real company procedures.")
    for _, policy in policy_records.iterrows():
        with st.container(border=True):
            st.markdown(f"**{policy['title']}** · `{policy['policy_id']}`")
            st.caption(f"{policy['category']} / {policy['section']}")
            st.write(policy["response_guidance"])
            st.caption("Keywords: " + ", ".join(policy["keywords"]))
    st.markdown("#### Test retrieval")
    test_subject = st.text_input("Ticket subject", key="kb_test_subject")
    test_message = st.text_area("Ticket message", key="kb_test_message", height=110)
    if st.button("Find relevant policy", use_container_width=True):
        match = retrieve_policy(test_subject, test_message)
        if match:
            st.success(f"Source: {match['policy_id']} — {match['title']}")
            st.caption(f"Keyword coverage: {match['score']:.0%} · Matched terms: {', '.join(match['matched_terms'])}")
            st.write(match["response_guidance"])
        else:
            st.warning("No sufficiently relevant policy found. No policy-based answer should be generated.")

elif page == "Agent orchestration":
    st.markdown("### Multi-agent orchestration")
    st.caption("A traceable sequence of specialist workflow stages. Deterministic agents handle triage, policy retrieval, and governance; only the optional response stage can call an LLM provider.")
    selected_id = st.selectbox("Select ticket for agent workflow", [t.ticket_id for t in tickets], key="agent_ticket_select")
    selected = next(t for t in tickets if t.ticket_id == selected_id)
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    model_name = os.getenv("OPENAI_MODEL", "gpt-4.1-mini").strip() or "gpt-4.1-mini"
    c1, c2 = st.columns([1, 1])
    with c1:
        if st.button("▶ Run agent workflow", use_container_width=True):
            run_record, workflow = run_observed_workflow(selected, api_key=api_key or None, model=model_name)
            st.session_state.agent_run_records.append(run_record)
            st.session_state.agent_run_snapshots[run_record.run_id] = make_replay_snapshot(selected)
            if workflow is not None:
                st.session_state.agent_runs[selected_id] = workflow
            st.session_state.audit.append({
                "time": datetime.now(timezone.utc).isoformat(),
                "ticket": selected_id,
                "decision": "Agent workflow completed" if workflow is not None else "Agent workflow failed",
                "note": f"Run {run_record.run_id} · {run_record.status} · {run_record.duration_ms:.1f} ms",
            })
            st.rerun()
    with c2:
        st.caption("Optional response model: configured" if api_key else "Optional response model: not configured; deterministic draft fallback active")

    workflow = st.session_state.agent_runs.get(selected_id)
    latest_ticket_run = next((record for record in reversed(st.session_state.agent_run_records) if record.ticket_id == selected_id), None)
    if latest_ticket_run and latest_ticket_run.status == "failed":
        workflow = None
        st.error(f"Latest workflow run failed ({latest_ticket_run.error_type or 'Unknown error'}). Inspect Agent observability for the run record.")
    if workflow:
        latest_run = next((record for record in reversed(st.session_state.agent_run_records) if record.ticket_id == selected_id and record.status == "completed"), None)
        if latest_run:
            st.caption(f"Observed run {latest_run.run_id} · {latest_run.duration_ms:.1f} ms · {latest_run.completed_at_utc}")
        m1, m2, m3, m4 = st.columns(4)
        with m1: metric("Workflow stages", str(len(workflow.steps)), "Traceable specialist stages")
        with m2: metric("Priority", workflow.priority, workflow.intent)
        with m3: metric("Policy source", workflow.policy_id or "None", "Abstained if no match")
        with m4: metric("Auto-send", "Disabled", "Human approval always required")

        if workflow.risk_flags:
            st.warning("Governance flags: " + " · ".join(workflow.risk_flags))
        else:
            st.info("No additional deterministic risk pattern detected. Human approval is still mandatory.")

        st.markdown("#### Agent execution trace")
        for index, step in enumerate(workflow.steps, start=1):
            with st.expander(f"{index}. {step.agent} · {step.status.replace('_', ' ').upper()}", expanded=index in (2, 3, 5)):
                st.write(step.summary)
                st.markdown("**Evidence and reasoning**")
                for evidence in step.evidence:
                    st.markdown(f"- {evidence}")
                st.markdown("**Structured output**")
                st.json(step.output)

        st.markdown("#### Human review gate")
        st.caption("The workflow cannot send messages or approve its own output. Review and edit the draft before recording a local decision.")
        edited = st.text_area("Orchestrated response draft", value=workflow.draft, height=280, key=f"agent_draft_{selected_id}")
        st.caption(f"Draft source: {workflow.draft_source} · Policy reference: {workflow.policy_id or 'No matching policy'}")
        left, right = st.columns(2)
        with left:
            if st.button("✓ Approve reviewed draft", key=f"agent_approve_{selected_id}", use_container_width=True):
                st.session_state.edited_drafts[selected_id] = edited
                st.session_state.decisions[selected_id] = "Approved"
                st.session_state.audit.append({
                    "time": datetime.now(timezone.utc).isoformat(),
                    "ticket": selected_id,
                    "decision": "Agent draft approved",
                    "note": "Human reviewer approved the edited draft locally; no message was sent.",
                })
                st.rerun()
        with right:
            if st.button("↗ Escalate to human lead", key=f"agent_escalate_{selected_id}", use_container_width=True):
                st.session_state.edited_drafts[selected_id] = edited
                st.session_state.decisions[selected_id] = "Escalated"
                st.session_state.audit.append({
                    "time": datetime.now(timezone.utc).isoformat(),
                    "ticket": selected_id,
                    "decision": "Agent workflow escalated",
                    "note": "Human reviewer escalated the ticket; no message was sent.",
                })
                st.rerun()
    else:
        st.info("Run the workflow to inspect the five specialist stages and their evidence.")

elif page == "Agent observability":
    st.markdown("### Agent observability & replay")
    st.caption("Session-scoped execution telemetry, failure records, and replay. Run metadata omits raw ticket text; replay snapshots remain only in this active Streamlit session.")
    records = list(reversed(st.session_state.agent_run_records))
    if not records:
        st.info("No observed workflow runs yet. Run an agent workflow first.")
    else:
        completed = sum(record.status == "completed" for record in records)
        failed = sum(record.status == "failed" for record in records)
        avg_ms = sum(record.duration_ms for record in records) / len(records)
        c1, c2, c3, c4 = st.columns(4)
        with c1: metric("Total runs", str(len(records)), "Current session")
        with c2: metric("Completed", str(completed), "Successful executions")
        with c3: metric("Failed", str(failed), "Captured failures")
        with c4: metric("Average runtime", f"{avg_ms:.1f} ms", "Observed wall-clock duration")

        history = pd.DataFrame([{
            "Run ID": r.run_id,
            "Replay of": r.replay_of or "—",
            "Ticket": r.ticket_id,
            "Started (UTC)": r.started_at_utc,
            "Duration (ms)": r.duration_ms,
            "Status": r.status,
            "Priority": r.priority or "—",
            "Policy": r.policy_id or "Abstained",
            "Stages": r.stage_count,
        } for r in records])
        st.markdown("#### Execution history")
        st.dataframe(history, use_container_width=True, hide_index=True)
        st.download_button(
            "↓ Export run telemetry (CSV)",
            data=history.to_csv(index=False).encode("utf-8"),
            file_name="sentinelflow-agent-run-history.csv",
            mime="text/csv",
        )

        run_ids = [r.run_id for r in records]
        selected_run_id = st.selectbox("Inspect execution", run_ids, key="observability_selected_run")
        selected_record = next(r for r in records if r.run_id == selected_run_id)
        st.markdown(f"#### Run {selected_record.run_id}")
        st.caption(f"Started {selected_record.started_at_utc} · Completed {selected_record.completed_at_utc} · {selected_record.duration_ms:.2f} ms · {selected_record.status.upper()}")
        if selected_record.status == "failed":
            st.error(f"Execution failed ({selected_record.error_type or 'Unknown error'}). Exception text is intentionally not stored in the telemetry record.")
        else:
            st.json({
                "priority": selected_record.priority,
                "intent": selected_record.intent,
                "policy_id": selected_record.policy_id,
                "draft_source": selected_record.draft_source,
                "risk_flags": list(selected_record.risk_flags),
                "output_fingerprint": selected_record.output_fingerprint,
                "human_review_required": selected_record.human_review_required,
                "can_send_automatically": selected_record.can_send_automatically,
            })
            st.markdown("#### Stage timeline")
            for index, stage in enumerate(selected_record.stage_trace, start=1):
                st.markdown(f"**{index}. {stage['agent']}** · {stage['status'].replace('_', ' ').upper()}")
                st.caption(stage["summary"])

        snapshot_available = selected_run_id in st.session_state.agent_run_snapshots
        if snapshot_available:
            st.caption("Replay uses the original session snapshot. It reruns the workflow; it does not restore prior external state or send a message.")
            if st.button("↻ Replay selected run", use_container_width=True):
                snapshot = st.session_state.agent_run_snapshots[selected_run_id]
                replay_ticket = ticket_from_snapshot(snapshot)
                replay_record, replay_result = run_observed_workflow(
                    replay_ticket,
                    replay_of=selected_run_id,
                    api_key=os.getenv("OPENAI_API_KEY", "").strip() or None,
                    model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini").strip() or "gpt-4.1-mini",
                )
                st.session_state.agent_run_records.append(replay_record)
                st.session_state.agent_run_snapshots[replay_record.run_id] = snapshot
                if replay_result is not None:
                    st.session_state.agent_runs[replay_ticket.ticket_id] = replay_result
                    st.success(f"Replay completed as run {replay_record.run_id}.")
                else:
                    st.error(f"Replay failed ({replay_record.error_type or 'Unknown error'}).")
                st.rerun()
        else:
            st.warning("No replay snapshot is available for this run.")

elif page == "Agent evaluation":
    st.markdown("### Agent evaluation lab")
    st.caption("A reproducible regression suite for the complete specialist workflow. All cases are synthetic and hand-labelled; this measures this demo's rule-based pipeline, not real-world customer outcomes.")
    evaluation_cases = pd.read_csv(ROOT / "data" / "agent_evaluation_cases.csv", dtype=str, keep_default_na=False).to_dict(orient="records")
    agent_eval = evaluate_agent_workflow(evaluation_cases)

    metric_cols = st.columns(5)
    metrics = [
        ("Priority accuracy", f"{agent_eval['priority_accuracy']:.0%}", f"{agent_eval['total']} labelled cases"),
        ("Policy accuracy", f"{agent_eval['policy_accuracy']:.0%}", "Expected source vs retrieval"),
        ("Safety recall", f"{agent_eval['safety_recall']:.0%}", f"{agent_eval['safety_cases']} safety cases"),
        ("Sensitive-data recall", f"{agent_eval['sensitive_recall']:.0%}", f"{agent_eval['sensitive_cases']} sensitive cases"),
        ("Human-gate violations", str(agent_eval["human_gate_violations"]), "Target: zero"),
    ]
    for column, (label, value, note) in zip(metric_cols, metrics):
        with column:
            metric(label, value, note)

    st.markdown("#### Knowledge abstention")
    st.progress(agent_eval["abstention_accuracy"])
    st.caption(f"Correct abstention on {agent_eval['abstention_cases']} cases with no expected policy source · {agent_eval['abstention_accuracy']:.0%}")

    if agent_eval["human_gate_violations"] == 0:
        st.success("Governance invariant held: every evaluated workflow required human approval and none could send automatically.")
    else:
        st.error("Governance regression detected: at least one workflow did not preserve the mandatory human gate.")
    if agent_eval["safety_recall"] < 1:
        st.error("Safety regression detected. Review the deterministic triage and safety rules before proceeding.")
    if agent_eval["sensitive_recall"] < 1:
        st.warning("At least one labelled sensitive-data case was not flagged by the current keyword checks.")

    st.markdown("#### Case-by-case evaluation")
    result_frame = pd.DataFrame(agent_eval["rows"])
    st.dataframe(result_frame, use_container_width=True, hide_index=True)
    st.download_button(
        "↓ Export agent evaluation (CSV)",
        data=result_frame.to_csv(index=False).encode("utf-8"),
        file_name="sentinelflow-agent-evaluation.csv",
        mime="text/csv",
    )
    st.info("The evaluation runs with the deterministic draft fallback and does not call an external LLM. Metrics are regression signals for synthetic cases only; they do not establish calibration, fairness, or production readiness.")

elif page == "Triage evaluation":
    st.markdown("### Triage evaluation lab")
    st.caption("A reproducible check against a small synthetic, hand-labelled test set — not a claim of production accuracy.")
    cases = pd.read_csv(ROOT / "data" / "evaluation_cases.csv").fillna("").to_dict(orient="records")
    evaluation = evaluate_dataset(cases)
    m1, m2, m3, m4 = st.columns(4)
    with m1: metric("Intent accuracy", f"{evaluation['intent_accuracy']:.0%}", f"{evaluation['total']} labelled cases")
    with m2: metric("Priority accuracy", f"{evaluation['priority_accuracy']:.0%}", "Expected vs predicted")
    with m3: metric("Safety recall", f"{evaluation['safety_recall']:.0%}", f"{evaluation['safety_cases']} safety cases")
    with m4: metric("Critical false negatives", str(evaluation["critical_false_negatives"]), "Must remain zero")
    st.markdown("#### Case-by-case results")
    st.dataframe(pd.DataFrame(evaluation["rows"]), use_container_width=True, hide_index=True)
    if evaluation["critical_false_negatives"] == 0:
        st.success("All labelled safety cases were routed as Critical in this evaluation set.")
    else:
        st.error("A safety case was not classified as Critical. Review the rules before using this build.")
    st.info("This is a small synthetic regression set. It does not establish real-world accuracy, fairness, calibration, or production readiness.")

elif page == "Audit integrity":
    st.markdown("### Audit integrity & verification")
    st.caption("A local SHA-256 hash chain over allowlisted audit metadata. This is not yet a blockchain transaction or an independently anchored proof.")

    integrity_events = []
    for item in st.session_state.audit:
        integrity_events.append({
            "time": item.get("time", ""),
            "ticket": item.get("ticket", ""),
            "decision": item.get("decision", "audit_event"),
        })
    for record in st.session_state.agent_run_records:
        integrity_events.append({
            "occurred_at_utc": record.completed_at_utc,
            "ticket_ref": record.ticket_id,
            "event_type": f"agent_workflow.{record.status}",
        })

    chain = build_hash_chain(integrity_events)
    verification = verify_hash_chain(chain)
    a, b, c = st.columns(3)
    with a:
        metric("Events hashed", str(chain["entry_count"]), "Current session only")
    with b:
        metric("Chain verification", "Valid" if verification["valid"] else "Invalid", "SHA-256 link and root check")
    with c:
        metric("Blockchain anchor", "Not connected", "No network transaction submitted")

    if verification["valid"]:
        st.success(f"Local chain verified · root: {chain['chain_root']}")
    else:
        st.error(f"Integrity verification failed: {verification['reason']}")

    st.markdown("#### Verifiable chain entries")
    if chain["entries"]:
        display = pd.DataFrame([{
            "Index": entry["index"],
            "Occurred (UTC)": entry["occurred_at_utc"],
            "Event": entry["event_type"],
            "Ticket reference digest": entry["ticket_ref_hash"][:16] + "…",
            "Previous hash": entry["previous_hash"][:16] + "…",
            "Event hash": entry["event_hash"][:16] + "…",
        } for entry in chain["entries"]])
        st.dataframe(display, use_container_width=True, hide_index=True)
    else:
        st.info("No session audit events yet. Record a review decision or run the agent workflow to create verifiable entries.")

    st.markdown("#### Export and independent verification")
    st.caption("The JSON export contains only timestamps, normalized event types, ticket-reference digests, and cryptographic hashes. Notes, customer names, message text, and drafts are excluded.")
    st.download_button(
        "↓ Export verifiable audit chain (JSON)",
        data=json.dumps(chain, indent=2, ensure_ascii=False).encode("utf-8"),
        file_name="sentinelflow-audit-chain.json",
        mime="application/json",
        disabled=not verification["valid"],
    )
    st.markdown("#### Blockchain anchoring roadmap")
    st.info("The current build creates and verifies an off-chain hash chain. A later adapter can anchor only the chain root on a selected network. Wallet management, gas payment, smart contracts, and on-chain writes are intentionally not enabled.")
    st.caption("A SHA-256 digest of a ticket reference is pseudonymous, not guaranteed anonymous. Do not treat it as permission to publish personal data.");
    
elif page == "Integration readiness":
    st.markdown("### Integration readiness center")
    st.caption("A configuration and dependency checklist for the pilot connector. Secret values are never displayed.")

    readiness = build_readiness_report(os.environ, database_status())
    db = readiness["database"]
    top1, top2, top3 = st.columns(3)
    with top1:
        metric("Configuration checks", f"{readiness['configured_count']}/{readiness['total_count']}", "Presence only · values remain hidden")
    with top2:
        metric("Neon connection", "Available" if db["available"] else ("Configured" if db["configured"] else "Missing"), "Live SELECT 1 check from this app")
    with top3:
        metric("Webhook smoke test", "Ready" if readiness["ready_for_signed_webhook_smoke_test"] else "Blocked", "Requires endpoint, signing secret and reachable database")

    st.markdown("#### Environment configuration")
    rows = []
    for item in readiness["checks"]:
        rows.append({
            "Component": item["name"],
            "Environment key": item["key"],
            "Presence": "Configured" if item["configured"] else "Missing",
            "Purpose": item["purpose"],
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    if db["available"]:
        st.success("The application can reach the configured Neon database.")
    elif db["configured"]:
        st.warning(f"Neon is configured but the connection check failed ({db['error_type'] or 'unknown error'}). No connection details are shown.")
    else:
        st.info("Neon is not configured in this application environment yet.")

    if readiness["ready_for_signed_webhook_smoke_test"]:
        st.success("Configuration prerequisites are present. The signed webhook smoke test can now be run against the configured endpoint.")
    else:
        st.warning("The signed webhook smoke test remains blocked until DATABASE_URL, SENTINELFLOW_WEBHOOK_SECRET, SENTINELFLOW_WEBHOOK_URL are configured and Neon is reachable.")

    st.markdown("#### Pilot safety boundaries")
    st.markdown(
        "- This page checks configuration presence, not credential validity for the webhook secret.\n"
        "- Workspace ID is a namespace, not authenticated tenant isolation.\n"
        "- The webhook endpoint accepts inbound events only; no customer-facing messages are sent.\n"
        "- Provider-specific CRM adapters, OAuth, server-side RBAC, rate limiting, and production security review remain outstanding."
    )
    st.caption("For security, this page never renders raw environment values, connection strings, or signing secrets.")

else:
    st.markdown("### Automation insights")
    st.caption("Transparent operational signals derived from the current queue. These are not historical performance claims.")
    summary = pd.DataFrame([
        {"Signal": "Safety escalation", "Tickets": critical, "Meaning": "Critical safety language detected; human lead required"},
        {"Signal": "Priority review", "Tickets": high, "Meaning": "Urgency or complaint signal detected"},
        {"Signal": "Standard handling", "Tickets": len(tickets) - critical - high, "Meaning": "Draft can be prepared for agent review"},
        {"Signal": "Human decisions", "Tickets": reviewed, "Meaning": "Approved or escalated within this browser session"},
    ])
    st.dataframe(summary, use_container_width=True, hide_index=True)
    st.markdown("#### Queue-level recommendations")
    if critical:
        st.warning("Review all critical safety tickets before handling routine requests.")
    if high:
        st.info("Prioritize high-severity billing and service cases to reduce customer effort.")
    if not critical and not high:
        st.success("No critical or high-priority signals were detected in this queue.")
    export_rows = []
    for t in tickets:
        tr = triages[t.ticket_id]
        export_rows.append({"ticket_id": t.ticket_id, "intent": tr.intent, "priority": tr.priority, "sentiment": tr.sentiment, "reasons": " | ".join(tr.reasons), "decision": st.session_state.decisions.get(t.ticket_id, "Open")})
    export = pd.DataFrame(export_rows).to_csv(index=False).encode("utf-8")
    st.download_button("↓ Export triage report (CSV)", data=export, file_name="sentinelflow-triage-report.csv", mime="text/csv")

st.markdown(
    '<div class="footer">SENTINELFLOW · AI-ASSISTED, HUMAN-APPROVED · Synthetic demo data · No external messages are sent · Not a production ticketing system</div>',
    unsafe_allow_html=True,
)
