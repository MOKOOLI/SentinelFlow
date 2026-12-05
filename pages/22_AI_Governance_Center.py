from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.model_governance import set_review_status, summarize_governance_runs  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.provider_budget import BudgetGuardError, BudgetPolicy  # noqa: E402
from sentinelflow.postgres_budget import PostgresBudgetGuard  # noqa: E402
from sentinelflow.tenant_ai_plans import get_tenant_ai_plan  # noqa: E402

st.set_page_config(page_title="AI Governance Center | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.gov-hero {background:linear-gradient(125deg,#142f45,#101b2a);border:1px solid #2a5364;border-radius:18px;padding:24px;margin-bottom:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ AI Governance & Model Evaluation")
st.caption("Model operations · evidence quality signals · human oversight")
st.markdown(
    '<div class="gov-hero"><h3 style="margin:0;color:#e8f4fb">Measure the model. Keep humans accountable.</h3>'
    '<p style="color:#a9bdce;margin:8px 0 0">Review model-run latency, token usage, evidence citation coverage and analyst decisions without retaining generated content.</p></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to access AI governance.")
    st.stop()
try:
    identity = validate_identity_claims(st.user.to_dict())
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
tenant_id = st.session_state.get("sentinelflow_selected_tenant")
if not database_url or not tenant_id:
    st.error("Select an organization in the main workspace first.")
    st.stop()

try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
except TenantContextError:
    st.error("Your verified organization membership does not permit governance access.")
    st.stop()
except Exception:
    st.error("Governance access context is unavailable. No unscoped fallback is shown.")
    st.stop()

if context.role not in {Role.OWNER, Role.ADMIN, Role.AUDITOR}:
    st.error("AI governance access is limited to Owner, Admin, and Auditor roles.")
    st.stop()

st.markdown("### Provider budget & rate guard")
try:
    with psycopg.connect(database_url, connect_timeout=5) as plan_conn:
        active_plan = get_tenant_ai_plan(plan_conn, context)
    if active_plan is None:
        raise BudgetGuardError("No organization AI plan is assigned.")
    policy = active_plan.budget_policy()
    persistent_budget_guard = PostgresBudgetGuard(database_url)
    budget = persistent_budget_guard.snapshot(
        str(context.tenant_id), str(context.user_id), context.role, policy
    )
    b1, b2, b3 = st.columns(3)
    b1.metric("Requests in rate window", f'{budget["requests_in_window"]}/{policy.max_requests}')
    b2.metric(
        "30-day token units",
        f'{budget["tokens_used_30d"] + budget["tokens_reserved"]:,}/{policy.token_budget_30d:,}',
    )
    b3.metric("Active requests", f'{budget["active_requests"]}/{policy.max_concurrent}')
    st.caption(
        f'Plan: {active_plan.plan_code.title()} · Rate window: {policy.window_seconds}s · '
        f'External AI: {"enabled" if active_plan.external_ai_enabled else "disabled"} · '
        f'Approved models: {", ".join(active_plan.allowed_models) if active_plan.allowed_models else "none"} · '
        "Token units are not monetary cost. Usage is read from the shared PostgreSQL ledger."
    )
except BudgetGuardError as exc:
    st.error(f"Budget policy configuration is invalid: {exc}")

st.markdown("### Operational overview")
st.info("Governance records are session-scoped and contain operational metadata only. They are not persisted to Neon. Missing runs are not replaced with synthetic telemetry.")

records_key = f"sf_ai_governance_runs_{context.tenant_id}"
records = list(st.session_state.get(records_key, []))[-200:]
summary = summarize_governance_runs(records)

if not records:
    st.warning("No AI model runs have been recorded in this session yet. Run an explicitly consented analysis in the AI Investigation Copilot to populate this center.")
    metrics = st.columns(4)
    metrics[0].metric("Model runs", "—")
    metrics[1].metric("Average latency", "—")
    metrics[2].metric("Token usage", "—")
    metrics[3].metric("Pending reviews", "—")
    st.markdown("### Evaluation dimensions")
    st.markdown(
        "- **Evidence citation rate:** findings with validated references / all findings\n"
        "- **Evidence coverage:** distinct cited references / available references\n"
        "- **Human review:** verified, needs revision, rejected, and pending decisions\n"
        "- **Performance:** response latency and provider-reported token usage"
    )
    st.caption("Citation checks validate reference existence, not the truth of a claim. This dashboard does not calculate hallucination rate or factual accuracy.")
    st.stop()

m1, m2, m3, m4 = st.columns(4)
m1.metric("Model runs", summary["total_runs"])
m2.metric("Average latency", f'{summary["average_latency_ms"]:.0f} ms' if summary["average_latency_ms"] is not None else "Unavailable")
m3.metric("Measured tokens", f'{summary["total_tokens"]:,}' if summary["total_tokens"] is not None else "Unavailable")
m4.metric("Pending reviews", summary["pending_reviews"])

m5, m6, m7 = st.columns(3)
m5.metric("Finding citation rate", f'{summary["finding_citation_rate"]:.0%}' if summary["finding_citation_rate"] is not None else "—")
m6.metric("Evidence coverage", f'{summary["evidence_coverage_rate"]:.0%}' if summary["evidence_coverage_rate"] is not None else "—")
m7.metric("Human review completion", f'{summary["human_review_rate"]:.0%}' if summary["human_review_rate"] is not None else "—")

st.markdown("### Review outcomes")
st.caption(
    f'Verified: {summary["verified_runs"]} · Needs revision: {summary["needs_revision_runs"]} · '
    f'Rejected: {summary["rejected_runs"]} · Pending: {summary["pending_reviews"]}'
)
rows = [
    {
        "Run reference": item.run_id,
        "Created (UTC)": item.created_at_utc,
        "Model": item.model,
        "Latency (ms)": item.latency_ms,
        "Input tokens": item.input_tokens if item.input_tokens is not None else "—",
        "Output tokens": item.output_tokens if item.output_tokens is not None else "—",
        "Findings": item.finding_count,
        "Cited findings": item.cited_finding_count,
        "Evidence coverage": f"{item.cited_evidence_count}/{item.evidence_count}",
        "Human review": item.review_status.replace("_", " ").title(),
    }
    for item in reversed(records)
]
st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

st.markdown("### Human review queue")
pending = [item for item in reversed(records) if item.review_status == "pending"]
if not pending:
    st.success("All recorded runs have a review decision.")
else:
    if context.role == Role.AUDITOR:
        st.info("Auditor access is read-only. Owner or Admin must record review decisions.")
    else:
        selected = st.selectbox(
            "Select a model run",
            pending,
            format_func=lambda item: f"{item.run_id} · {item.model} · {item.created_at_utc}",
        )
        decision = st.selectbox(
            "Review decision",
            ["verified", "needs_revision", "rejected"],
            format_func=lambda value: {
                "verified": "Verified by analyst",
                "needs_revision": "Needs revision",
                "rejected": "Rejected",
            }[value],
        )
        if st.button("Save human review decision", type="primary"):
            updated = set_review_status(records, selected.run_id, decision)
            st.session_state[records_key] = list(updated)[-200:]
            st.success("Review decision saved to this session.")
            st.rerun()

st.caption("No generated text, customer data, case identifiers, or raw evidence are retained in this governance ledger. Token counts are not monetary cost estimates. Human review is mandatory.")
