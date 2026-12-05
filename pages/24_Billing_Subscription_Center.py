from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.billing import (  # noqa: E402
    BillingAccessError,
    format_minor_amount,
    get_billing_snapshot,
    list_billing_invoices,
)
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.stripe_billing import (  # noqa: E402
    StripeBillingError,
    StripeSandboxSettings,
    create_sandbox_checkout_session,
)

st.set_page_config(page_title="Billing & Subscription | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.billing-hero {background:linear-gradient(125deg,#142f45,#101b2a);border:1px solid #2a5364;border-radius:18px;padding:24px;margin-bottom:16px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("# ◈ Billing & Subscription Center")
st.caption("Subscription status · renewal cycle · invoices · payment readiness")
st.markdown(
    '<div class="billing-hero"><h3 style="margin:0;color:#e8f4fb">A clear view of your organization subscription.</h3>'
    '<p style="color:#a9bdce;margin:8px 0 0">Review plan status, billing periods and provider-issued invoices in one secure workspace.</p></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to access billing.")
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
        snapshot = get_billing_snapshot(conn, context)
        invoices = list_billing_invoices(conn, context, limit=50)
except BillingAccessError:
    st.error("Billing details are restricted to the verified organization Owner.")
    st.stop()
except TenantContextError:
    st.error("Your verified organization membership does not permit billing access.")
    st.stop()
except Exception:
    st.error("Billing records are unavailable. Review and apply migration 20261205_007_saas_billing.sql before enabling this module.")
    st.stop()

if snapshot is None:
    st.warning("No billing account is connected to this organization yet.")
    st.info("Your organization can continue using its current pilot setup. No payment method, subscription or invoice has been fabricated.")
else:
    status = snapshot.status.replace("_", " ").title()
    status_color = {
        "Active": "🟢", "Trialing": "🟦", "Past Due": "🟠",
        "Canceled": "⚪", "Unpaid": "🔴", "Paused": "🟠",
    }.get(status, "⚪")
    st.markdown("### Current subscription")
    a, b, c, d = st.columns(4)
    a.metric("Status", f"{status_color} {status}")
    b.metric("Plan", snapshot.plan_code.title() if snapshot.plan_code else "Not assigned")
    c.metric("Subscription amount", format_minor_amount(snapshot.amount_minor, snapshot.currency))
    d.metric("Billing cycle", snapshot.interval_unit.title() if snapshot.interval_unit else "Not configured")
    p1, p2 = st.columns(2)
    p1.write("**Billing provider**")
    p1.write(snapshot.provider_code.title() if snapshot.provider_code else "Not configured")
    p2.write("**Billing email**")
    p2.write(snapshot.billing_email or "Not configured")
    st.markdown("### Renewal & subscription timeline")
    t1, t2, t3 = st.columns(3)
    t1.metric("Period starts", snapshot.current_period_start.strftime("%d %b %Y") if snapshot.current_period_start else "—")
    t2.metric("Period ends", snapshot.current_period_end.strftime("%d %b %Y") if snapshot.current_period_end else "—")
    t3.metric("Cancel at period end", "Yes" if snapshot.cancel_at_period_end else "No")
    if snapshot.trial_ends_at:
        st.info("Trial ends: " + snapshot.trial_ends_at.strftime("%d %b %Y %H:%M UTC"))
    if snapshot.canceled_at:
        st.caption("Cancellation recorded: " + snapshot.canceled_at.strftime("%d %b %Y %H:%M UTC"))

st.markdown("### Invoice history")
if invoices:
    for invoice in invoices:
        with st.container(border=True):
            left, middle, right = st.columns([2, 2, 1])
            left.markdown("**" + (invoice.invoice_number or "Provider invoice") + "**")
            left.caption(invoice.issued_at.strftime("%d %b %Y") if invoice.issued_at else "Issue date unavailable")
            middle.write(invoice.status.replace("_", " ").title())
            middle.caption("Paid: " + format_minor_amount(invoice.amount_paid_minor, invoice.currency))
            right.markdown("**" + format_minor_amount(invoice.amount_due_minor, invoice.currency) + "**")
            if invoice.hosted_invoice_url:
                right.link_button("View invoice", invoice.hosted_invoice_url, use_container_width=True)
            elif invoice.invoice_pdf_url:
                right.link_button("Download PDF", invoice.invoice_pdf_url, use_container_width=True)
else:
    st.info("No provider-issued invoices are available for this organization yet.")

st.markdown("### Payment integration")
provider = os.getenv("SENTINELFLOW_BILLING_PROVIDER", "").strip().lower()
if provider == "stripe":
    try:
        stripe_settings = StripeSandboxSettings.from_env()
    except StripeBillingError:
        st.warning(
            "Stripe is selected, but sandbox checkout is locked. Configure the test-mode secret, "
            "webhook signing secret, HTTPS public app URL and all server-owned plan price IDs first."
        )
    else:
        if snapshot is None or snapshot.provider_code != "stripe":
            st.info(
                "A Stripe billing account must be provisioned for this organization before checkout can start. "
                "No account or subscription will be created from browser-supplied tenant data."
            )
        else:
            st.success("Stripe test-mode checkout is configured. Card details are entered only on Stripe-hosted Checkout.")
            selected_plan = st.selectbox(
                "Choose a subscription plan",
                options=list(stripe_settings.price_ids.keys()),
                format_func=lambda value: value.replace("_", " ").title(),
                key="sentinelflow_stripe_plan",
            )
            checkout_key = f"sentinelflow_stripe_checkout:{context.tenant_id}:{selected_plan}"
            if st.button("Continue to secure Stripe Checkout", type="primary", use_container_width=True):
                try:
                    checkout = create_sandbox_checkout_session(
                        stripe_settings,
                        tenant_id=context.tenant_id,
                        plan_code=selected_plan,
                        billing_email=snapshot.billing_email,
                    )
                    st.session_state[checkout_key] = checkout
                except StripeBillingError:
                    st.error("Stripe could not create a sandbox checkout session. No payment was taken.")
            checkout = st.session_state.get(checkout_key)
            if isinstance(checkout, dict) and isinstance(checkout.get("checkout_url"), str):
                st.link_button(
                    "Open secure Stripe Checkout",
                    checkout["checkout_url"],
                    type="primary",
                    use_container_width=True,
                )
                st.caption("Sandbox session: " + str(checkout.get("session_id", "created")))
elif provider == "paddle":
    st.info("Paddle is selected in server configuration. Its checkout flow is not enabled in this Stripe sandbox pilot.")
else:
    st.warning("No billing provider is configured. Checkout and payment actions are intentionally unavailable.")
st.caption(
    "Security: this page is Owner-only. SentinelFlow never receives or stores card numbers or CVCs. "
    "Only signed provider webhooks can change subscription and invoice state; browser redirects do not activate subscriptions."
)
