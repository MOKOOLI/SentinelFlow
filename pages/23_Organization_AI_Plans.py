from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.tenant_ai_plans import (  # noqa: E402
    PLAN_PRESETS,
    PlanPolicyError,
    configured_model_catalog,
    get_tenant_ai_plan,
    list_tenant_ai_plan_events,
    update_tenant_ai_plan,
    validate_plan,
)

st.set_page_config(page_title="Organization AI Plans | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.plan-hero {background:linear-gradient(125deg,#142f45,#101b2a);border:1px solid #2a5364;border-radius:18px;padding:24px;margin-bottom:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Organization Plans & Quotas")
st.caption("Tenant plan governance · model access · usage boundaries")
st.markdown(
    '<div class="plan-hero"><h3 style="margin:0;color:#e8f4fb">Every organization. Clear limits. Controlled AI access.</h3>'
    '<p style="color:#a9bdce;margin:8px 0 0">Manage request capacity, token budgets, concurrency and approved model access with an auditable policy history.</p></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to manage organization plans.")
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
        current_plan = get_tenant_ai_plan(conn, context)
        events = list_tenant_ai_plan_events(conn, context, limit=30)
except TenantContextError:
    st.error("Your verified organization membership does not permit plan access.")
    st.stop()
except Exception:
    st.error("The plan schema is unavailable. Review and apply migration 20261205_006_tenant_ai_plans.sql before enabling this module.")
    st.stop()

if context.role not in {Role.OWNER, Role.ADMIN, Role.AUDITOR, Role.ANALYST}:
    st.error("Your organization role cannot access AI plan information.")
    st.stop()

if current_plan:
    st.markdown("### Active organization policy")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Plan", current_plan.plan_code.title())
    m2.metric("Requests / hour", f"{current_plan.max_requests:,}")
    m3.metric("30-day token units", f"{current_plan.token_budget_30d:,}")
    m4.metric("Concurrent requests", current_plan.max_concurrent)
    st.caption(
        "External AI: " + ("Enabled by organization policy" if current_plan.external_ai_enabled else "Disabled")
        + " · Allowed models: " + (", ".join(current_plan.allowed_models) if current_plan.allowed_models else "None")
    )
else:
    st.warning("No organization plan is assigned yet. External AI requests are blocked until an Owner saves a plan.")

if context.role != Role.OWNER:
    st.info("Plan changes are Owner-only. Your role has read-only access to the current policy and audit history.")
else:
    st.markdown("### Configure organization plan")
    try:
        model_catalog = configured_model_catalog()
    except PlanPolicyError as exc:
        model_catalog = ()
        st.error(str(exc) + " Configure SENTINELFLOW_AI_MODEL_CATALOG on the server before granting model access.")

    plan_options = ["pilot", "team", "enterprise", "custom"]
    selected_code = st.selectbox(
        "Plan template",
        plan_options,
        index=plan_options.index(current_plan.plan_code) if current_plan and current_plan.plan_code in plan_options else 0,
        format_func=lambda value: {
            "pilot": "Pilot · controlled evaluation",
            "team": "Team · collaborative operations",
            "enterprise": "Enterprise · higher capacity",
            "custom": "Custom · operator-defined quotas",
        }[value],
    )
    preset = PLAN_PRESETS.get(selected_code, PLAN_PRESETS["pilot"])
    defaults = {
        "max_requests": current_plan.max_requests if current_plan else preset["max_requests"],
        "window_seconds": current_plan.window_seconds if current_plan else preset["window_seconds"],
        "token_budget_30d": current_plan.token_budget_30d if current_plan else preset["token_budget_30d"],
        "max_concurrent": current_plan.max_concurrent if current_plan else preset["max_concurrent"],
    }
    if selected_code != "custom":
        st.caption(
            f"Template reference: {preset['max_requests']:,} requests per hour · "
            f"{preset['token_budget_30d']:,} token units / 30 days · "
            f"{preset['max_concurrent']} concurrent. Values remain editable."
        )

    with st.form("tenant_ai_plan_form"):
        c1, c2 = st.columns(2)
        with c1:
            max_requests = st.number_input("Maximum requests in rate window", min_value=1, max_value=10_000, value=defaults["max_requests"], step=1)
            window_seconds = st.number_input("Rate window (seconds)", min_value=60, max_value=86_400, value=defaults["window_seconds"], step=60)
        with c2:
            token_budget = st.number_input("30-day token-unit budget", min_value=1, max_value=100_000_000, value=defaults["token_budget_30d"], step=10_000)
            max_concurrent = st.number_input("Maximum concurrent requests", min_value=1, max_value=100, value=defaults["max_concurrent"], step=1)
        external_enabled = st.checkbox(
            "Allow external AI for this organization",
            value=current_plan.external_ai_enabled if current_plan else False,
            help="This is only one of several gates. The global server flag, server-side provider key, approved model and per-request analyst consent are still required.",
        )
        selected_models = st.multiselect(
            "Approved provider models",
            options=list(model_catalog),
            default=[item for item in (current_plan.allowed_models if current_plan else ()) if item in model_catalog],
            disabled=not model_catalog,
            help="Only models explicitly included in the server operator's model catalog can be selected.",
        )
        st.caption("No prices or payment data are configured here. Token units are usage controls, not currency.")
        submitted = st.form_submit_button("Save organization plan", type="primary")
    if submitted:
        try:
            plan = validate_plan(
                plan_code=selected_code,
                max_requests=int(max_requests),
                window_seconds=int(window_seconds),
                token_budget_30d=int(token_budget),
                max_concurrent=int(max_concurrent),
                external_ai_enabled=external_enabled,
                allowed_models=selected_models,
                model_catalog=model_catalog,
            )
            with psycopg.connect(database_url, connect_timeout=5) as conn:
                update_tenant_ai_plan(conn, context, plan)
            st.success("Organization AI plan saved and audit event recorded.")
            st.rerun()
        except (PlanPolicyError, ValueError) as exc:
            st.error(str(exc))
        except Exception:
            st.error("The plan could not be saved. No unverified success is reported.")

st.markdown("### Plan change history")
if events:
    import pandas as pd
    rows = [{
        "Changed (UTC)": item["created_at"].strftime("%Y-%m-%d %H:%M:%S") if hasattr(item["created_at"], "strftime") else str(item["created_at"]),
        "Event": item["event_type"],
        "Plan": item["plan_code"].title(),
        "Policy": (
            f'{item["policy_snapshot"].get("max_requests", "—"):,} req / '
            f'{item["policy_snapshot"].get("token_budget_30d", "—"):,} tokens / '
            f'{item["policy_snapshot"].get("max_concurrent", "—")} concurrent'
        ),
    } for item in events]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
else:
    st.info("No plan changes have been recorded for this organization.")

st.caption("Plan presets are engineering templates, not commercial offers. Only Owner can change policy. External AI remains subject to global operator controls and per-request consent.")
