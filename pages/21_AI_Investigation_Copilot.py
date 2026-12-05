from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.investigation_copilot import build_investigation_brief, render_brief_markdown  # noqa: E402
from sentinelflow.risk_cases import list_risk_cases  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.threat_detection import load_detection_events  # noqa: E402

st.set_page_config(page_title="AI Investigation Copilot | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.copilot-hero {background:linear-gradient(125deg,#142f45,#101b2a);border:1px solid #2a5364;border-radius:18px;padding:24px;margin-bottom:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ AI Security Investigation Copilot")
st.caption("Evidence-grounded investigation workspace · analyst-led decisions · privacy-first")
st.markdown(
    '<div class="copilot-hero"><h3 style="margin:0;color:#e8f4fb">Investigate with evidence, not guesswork.</h3>'
    '<p style="color:#a9bdce;margin:8px 0 0">Build a structured case brief, inspect the event timeline, test alternative explanations and export a review-ready report.</p></div>',
    unsafe_allow_html=True,
)
st.info("The investigation brief and analyst chat are generated locally. A separate external AI analysis is available only when explicitly enabled by an operator and individually authorized by the analyst. No automated verdict or containment action is made.")

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to investigate tenant incidents.")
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
        cases = list_risk_cases(conn, limit=200)
        events = load_detection_events(conn, hours=168, limit=5000)
except TenantContextError:
    st.error("Your verified organization membership does not permit investigation access.")
    st.stop()
except Exception:
    st.error("Investigation data is unavailable. No unscoped or synthetic fallback is shown.")
    st.stop()

if not cases:
    st.info("No persistent risk cases are available for this organization yet. Register a finding from the Threat Risk or Security Correlation workspace first.")
    st.stop()

scan_limited = len(events) >= 5000
if scan_limited:
    st.warning("The source scan reached 5,000 events. The report will disclose incomplete evidence coverage.")

selected = st.selectbox(
    "Select an incident to investigate",
    cases,
    format_func=lambda case: f"{case.severity.upper()} · {case.title} · {case.id[:8]} · {case.status}",
)
brief = build_investigation_brief(selected, events, source_scan_limited=scan_limited)

left, right, third = st.columns(3)
left.metric("Severity", selected.severity.upper())
right.metric("Rule score", f"{selected.risk_score}/100")
third.metric("Matching evidence", len(brief.evidence))

st.markdown("### Investigation summary")
st.markdown(f"**{brief.title}**")
st.caption(f"Case {brief.case_ref} · Actor {brief.actor_ref} · Detected {brief.detected_at.strftime('%Y-%m-%d %H:%M UTC')}")
st.write("**Recorded case explanation**")
st.write(selected.explanation)
st.write("**Original recommended action**")
st.write(selected.recommended_action)

tab_facts, tab_timeline, tab_hypotheses, tab_actions = st.tabs([
    "Observed facts", "Evidence timeline", "Hypotheses & questions", "Investigation steps"
])
with tab_facts:
    for fact in brief.observed_facts:
        st.markdown(f"- {fact}")
    st.caption("Facts above are derived from the persistent case record and allowlisted audit events.")
with tab_timeline:
    if brief.evidence:
        frame = pd.DataFrame([{
            "Timestamp (UTC)": item.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Recorded event": item.event_label,
            "Approved metadata": ", ".join(f"{key}: {value}" for key, value in item.safe_details) or "—",
        } for item in brief.evidence])
        st.dataframe(frame, use_container_width=True, hide_index=True)
    else:
        st.info("No matching allowlisted events were found for this actor in the selected 24-hour window.")
    if brief.evidence_truncated:
        st.warning("The timeline is limited to the latest 100 matching events.")
with tab_hypotheses:
    st.markdown("**Alternative explanations to validate — not conclusions**")
    for item in brief.hypotheses_to_validate:
        st.markdown(f"- {item}")
    st.markdown("**Questions for the analyst**")
    for item in brief.analyst_questions:
        st.markdown(f"- {item}")
with tab_actions:
    for index, item in enumerate(brief.recommended_steps, 1):
        st.markdown(f"**{index}. {item}**")
    st.caption("These are human-led review suggestions. No account, role, session, or network action is executed.")

st.markdown("### Evidence coverage and limitations")
for item in brief.limitations:
    st.markdown(f"- {item}")

report = render_brief_markdown(brief)
st.download_button(
    "Download investigation brief (Markdown)",
    data=report,
    file_name=f"sentinelflow-investigation-{brief.case_ref}.md",
    mime="text/markdown",
    type="primary",
)
st.caption("No automated containment or case mutation is performed. External AI analysis is a separate opt-in action requiring the server feature flag, a server-side provider key, and per-request analyst consent.")


from sentinelflow.investigation_chat import answer_investigation_question  # noqa: E402

st.markdown("### ◈ Incident Investigation Chat")
st.caption("Ask about evidence, information gaps, alternative explanations, next steps, or an executive summary.")
chat_key = f"sf_investigation_chat_{brief.case_ref}"
chat_history = st.session_state.setdefault(chat_key, [])

for message in chat_history:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        if message.get("refs"):
            st.caption("Evidence references: " + ", ".join(message["refs"]))
        if message.get("caveat"):
            st.caption("Scope: " + message["caveat"])

question = st.chat_input(
    "Ask a question about this incident…",
    key=f"sf_investigation_question_{brief.case_ref}",
    max_chars=500,
)
if question:
    try:
        answer = answer_investigation_question(question, brief)
        chat_history.append({"role": "user", "content": question})
        chat_history.append({
            "role": "assistant",
            "content": answer.answer,
            "refs": answer.evidence_refs,
            "caveat": answer.caveat,
        })
        st.rerun()
    except ValueError as exc:
        st.warning(str(exc))

st.caption("This is deterministic evidence-linked Q&A, not a connected LLM. Answers are limited to the current case brief; no external service receives tenant data.")


from sentinelflow.investigation_gateway import (
    InvestigationGatewayError,
    gateway_enabled,
    generate_investigation_analysis,
)
from sentinelflow.model_governance import record_governance_run
from sentinelflow.provider_budget import (
    BudgetGuardError,
    BudgetPolicy,
    actual_token_usage,
    estimate_analysis_token_budget,
)
from sentinelflow.postgres_budget import PostgresBudgetGuard
from sentinelflow.tenant_ai_plans import configured_model_catalog, get_tenant_ai_plan

st.markdown("### ◈ Secure AI Investigation Analysis")
try:
    with psycopg.connect(database_url, connect_timeout=5) as plan_conn:
        active_ai_plan = get_tenant_ai_plan(plan_conn, context)
    if active_ai_plan is None or not active_ai_plan.external_ai_enabled:
        raise BudgetGuardError("External AI is not enabled for this organization plan.")
    if not active_ai_plan.allowed_models:
        raise BudgetGuardError("This organization plan has no approved AI models.")
    server_model_catalog = configured_model_catalog()
    if any(model not in server_model_catalog for model in active_ai_plan.allowed_models):
        raise BudgetGuardError("The organization model allowlist is not approved by the current server catalog.")
    ai_allowed_models = active_ai_plan.allowed_models
    ai_budget_policy = active_ai_plan.budget_policy()
    persistent_budget_guard = PostgresBudgetGuard(database_url)
    ai_budget_snapshot = persistent_budget_guard.snapshot(
        str(context.tenant_id), str(context.user_id), context.role, ai_budget_policy
    )
    st.caption(
        f"Tenant guard · {ai_budget_snapshot['requests_in_window']}/{ai_budget_policy.max_requests} "
        f"requests per {ai_budget_policy.window_seconds}s · "
        f"{ai_budget_snapshot['tokens_used_30d'] + ai_budget_snapshot['tokens_reserved']:,}/"
        f"{ai_budget_policy.token_budget_30d:,} reserved/used token units · "
        f"{ai_budget_snapshot['active_requests']}/{ai_budget_policy.max_concurrent} active"
    )
except (BudgetGuardError, Exception) as exc:
    ai_budget_policy = None
    ai_allowed_models = ()
    st.error(f"Organization AI plan or budget ledger is unavailable. External requests are blocked: {exc}")
if not gateway_enabled():
    st.info("External AI analysis is disabled by the server feature flag. The deterministic investigation brief and local analyst chat remain available.")
else:
    provider_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not provider_key:
        st.warning("The AI feature flag is enabled, but the server-side provider key is not configured.")
    else:
        st.warning(
            "Optional external processing: if you consent below, SentinelFlow sends a minimized "
            "structured payload to the configured AI provider. Case titles, case IDs, actor references, "
            "free-text explanations, notes, customer content, emails, and raw identities are excluded. "
            "Provider retention and data residency remain subject to your organization's provider agreement."
        )
        if ai_budget_policy is None or not ai_allowed_models:
            st.info("An active organization plan with at least one approved model is required before external AI can run.")
        selected_ai_model = st.selectbox(
            "Organization-approved AI model",
            options=list(ai_allowed_models),
            disabled=not ai_allowed_models,
        ) if ai_allowed_models else None
        consent_key = f"sf_ai_consent_{brief.case_ref}"
        consent = st.checkbox(
            "I authorize one AI analysis request for this case using only the minimized evidence described above.",
            key=consent_key,
        )
        run_key = f"sf_ai_result_{brief.case_ref}"
        if st.button(
            "Run secure AI analysis",
            key=f"sf_ai_run_{brief.case_ref}",
            type="primary",
            disabled=(not consent or ai_budget_policy is None or selected_ai_model is None),
        ):
            try:
                if ai_budget_policy is None or selected_ai_model is None:
                    raise BudgetGuardError("The organization plan does not permit an external AI request.")
                reservation = persistent_budget_guard.reserve(
                    str(context.tenant_id),
                    str(context.user_id),
                    context.role,
                    estimate_analysis_token_budget(brief),
                    ai_budget_policy,
                )
                analysis = None
                try:
                    with st.spinner("Analyzing minimized evidence…"):
                        analysis = generate_investigation_analysis(brief, api_key=provider_key, model=selected_ai_model)
                finally:
                    # If usage is unavailable or the request errors, charge the
                    # estimate rather than permitting unmetered retry loops.
                    persistent_budget_guard.settle(
                        reservation,
                        str(context.tenant_id),
                        str(context.user_id),
                        context.role,
                        actual_token_usage(analysis) if analysis is not None else None,
                    )
                st.session_state[run_key] = analysis
                governance_key = f"sf_ai_governance_runs_{context.tenant_id}"
                governance_records = list(st.session_state.get(governance_key, []))
                governance_records.append(
                    record_governance_run(analysis, evidence_count=len(brief.evidence))
                )
                st.session_state[governance_key] = governance_records[-200:]
            except (InvestigationGatewayError, BudgetGuardError) as exc:
                st.error(str(exc))
        ai_result = st.session_state.get(run_key)
        if ai_result is not None:
            st.markdown("**AI-generated summary — verify before relying on it**")
            st.write(ai_result.summary)
            st.markdown("**Evidence-linked findings**")
            for finding in ai_result.findings:
                st.markdown("- " + finding["claim"])
                st.caption(
                    "Evidence: " + (", ".join(finding["evidence_refs"]) or "No direct evidence reference")
                )
            st.markdown("**Information gaps**")
            for item in ai_result.information_gaps:
                st.markdown("- " + item)
            st.markdown("**Recommended human checks**")
            for item in ai_result.recommended_checks:
                st.markdown("- " + item)
            st.caption(
                f"Provider model: {ai_result.provider_model}. This output is untrusted decision support; "
                "evidence references are checked against the current brief, but factual claims still require analyst verification."
            )
