"""Tenant AI plan policy and audit persistence."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from typing import Any

from sentinelflow.provider_budget import BudgetGuardError, BudgetPolicy
from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContext
from sentinelflow.tenant_db import set_tenant_context


class PlanPolicyError(ValueError):
    """Raised when a tenant plan is missing, invalid, or not authorized."""


@dataclass(frozen=True, slots=True)
class TenantAIPlan:
    plan_code: str
    max_requests: int
    window_seconds: int
    token_budget_30d: int
    max_concurrent: int
    external_ai_enabled: bool
    allowed_models: tuple[str, ...]

    def budget_policy(self) -> BudgetPolicy:
        return BudgetPolicy(
            max_requests=self.max_requests,
            window_seconds=self.window_seconds,
            token_budget_30d=self.token_budget_30d,
            max_concurrent=self.max_concurrent,
        )


PLAN_PRESETS = {
    "pilot": {"max_requests": 20, "window_seconds": 3600, "token_budget_30d": 100_000, "max_concurrent": 1},
    "team": {"max_requests": 200, "window_seconds": 3600, "token_budget_30d": 1_000_000, "max_concurrent": 3},
    "enterprise": {"max_requests": 1000, "window_seconds": 3600, "token_budget_30d": 10_000_000, "max_concurrent": 10},
}


def configured_model_catalog(environ: dict[str, str] | None = None) -> tuple[str, ...]:
    values = os.environ if environ is None else environ
    raw = values.get("SENTINELFLOW_AI_MODEL_CATALOG", "gpt-4.1-mini")
    models = tuple(dict.fromkeys(
        item.strip() for item in raw.split(",")
        if item.strip() and len(item.strip()) <= 80
    ))
    if not models or len(models) > 20:
        raise PlanPolicyError("The server AI model catalog is missing or invalid.")
    return models


def validate_plan(
    *,
    plan_code: str,
    max_requests: int,
    window_seconds: int,
    token_budget_30d: int,
    max_concurrent: int,
    external_ai_enabled: bool,
    allowed_models: tuple[str, ...] | list[str],
    model_catalog: tuple[str, ...],
) -> TenantAIPlan:
    if plan_code not in {*PLAN_PRESETS, "custom"}:
        raise PlanPolicyError("Unknown organization plan.")
    if any(
        not isinstance(value, int) or isinstance(value, bool)
        for value in (max_requests, window_seconds, token_budget_30d, max_concurrent)
    ):
        raise PlanPolicyError("Quota values must be whole numbers.")
    if not 1 <= max_requests <= 10_000:
        raise PlanPolicyError("Request quota must be between 1 and 10,000.")
    if not 60 <= window_seconds <= 86_400:
        raise PlanPolicyError("Rate window must be between 60 and 86,400 seconds.")
    if not 1 <= token_budget_30d <= 100_000_000:
        raise PlanPolicyError("30-day token budget is outside the supported range.")
    if not 1 <= max_concurrent <= 100:
        raise PlanPolicyError("Concurrent request limit must be between 1 and 100.")
    if not isinstance(external_ai_enabled, bool):
        raise PlanPolicyError("External AI access must be an explicit boolean.")
    if not isinstance(allowed_models, (tuple, list)) or len(allowed_models) > 20:
        raise PlanPolicyError("Invalid model allowlist.")
    models = tuple(dict.fromkeys(allowed_models))
    if any(not isinstance(model, str) or model not in model_catalog for model in models):
        raise PlanPolicyError("A selected model is not in the server-approved model catalog.")
    if external_ai_enabled and not models:
        raise PlanPolicyError("At least one approved model is required to enable external AI.")
    return TenantAIPlan(
        plan_code=plan_code,
        max_requests=max_requests,
        window_seconds=window_seconds,
        token_budget_30d=token_budget_30d,
        max_concurrent=max_concurrent,
        external_ai_enabled=external_ai_enabled,
        allowed_models=models,
    )


def get_tenant_ai_plan(conn, context: TenantContext) -> TenantAIPlan | None:
    set_tenant_context(
        conn, user_id=context.user_id, tenant_id=context.tenant_id, role=context.role
    )
    row = conn.execute(
        """
        SELECT plan_code, max_requests, window_seconds, token_budget_30d,
               max_concurrent, external_ai_enabled, allowed_models
        FROM public.sf_tenant_ai_plans WHERE tenant_id = %s
        """,
        (context.tenant_id,),
    ).fetchone()
    if not row:
        return None
    models = row[6] if isinstance(row[6], list) else json.loads(row[6])
    return TenantAIPlan(
        plan_code=row[0],
        max_requests=int(row[1]),
        window_seconds=int(row[2]),
        token_budget_30d=int(row[3]),
        max_concurrent=int(row[4]),
        external_ai_enabled=bool(row[5]),
        allowed_models=tuple(models),
    )


def update_tenant_ai_plan(
    conn,
    context: TenantContext,
    plan: TenantAIPlan,
) -> None:
    if context.role != Role.OWNER:
        raise PlanPolicyError("Only the organization Owner can change AI plans and quotas.")
    if not isinstance(plan, TenantAIPlan):
        raise PlanPolicyError("A validated tenant plan is required.")
    plan = validate_plan(
        plan_code=plan.plan_code,
        max_requests=plan.max_requests,
        window_seconds=plan.window_seconds,
        token_budget_30d=plan.token_budget_30d,
        max_concurrent=plan.max_concurrent,
        external_ai_enabled=plan.external_ai_enabled,
        allowed_models=plan.allowed_models,
        model_catalog=configured_model_catalog(),
    )
    set_tenant_context(
        conn, user_id=context.user_id, tenant_id=context.tenant_id, role=context.role
    )
    snapshot = asdict(plan)
    snapshot["allowed_models"] = list(plan.allowed_models)
    conn.execute(
        """
        INSERT INTO public.sf_tenant_ai_plans (
            tenant_id, plan_code, max_requests, window_seconds, token_budget_30d,
            max_concurrent, external_ai_enabled, allowed_models, updated_by
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s)
        ON CONFLICT (tenant_id) DO UPDATE SET
            plan_code = EXCLUDED.plan_code,
            max_requests = EXCLUDED.max_requests,
            window_seconds = EXCLUDED.window_seconds,
            token_budget_30d = EXCLUDED.token_budget_30d,
            max_concurrent = EXCLUDED.max_concurrent,
            external_ai_enabled = EXCLUDED.external_ai_enabled,
            allowed_models = EXCLUDED.allowed_models,
            updated_by = EXCLUDED.updated_by,
            updated_at = now()
        """,
        (
            context.tenant_id, plan.plan_code, plan.max_requests, plan.window_seconds,
            plan.token_budget_30d, plan.max_concurrent, plan.external_ai_enabled,
            json.dumps(list(plan.allowed_models)), context.user_id,
        ),
    )
    conn.execute(
        """
        INSERT INTO public.sf_tenant_ai_plan_events
            (tenant_id, actor_user_id, event_type, plan_code, policy_snapshot)
        VALUES (%s,%s,'plan_updated',%s,%s::jsonb)
        """,
        (
            context.tenant_id, context.user_id, plan.plan_code,
            json.dumps(snapshot, separators=(",", ":")),
        ),
    )


def list_tenant_ai_plan_events(conn, context: TenantContext, limit: int = 50) -> list[dict[str, Any]]:
    set_tenant_context(
        conn, user_id=context.user_id, tenant_id=context.tenant_id, role=context.role
    )
    rows = conn.execute(
        """
        SELECT event_type, plan_code, policy_snapshot, created_at
        FROM public.sf_tenant_ai_plan_events
        WHERE tenant_id = %s ORDER BY created_at DESC LIMIT %s
        """,
        (context.tenant_id, max(1, min(int(limit), 100))),
    ).fetchall()
    return [
        {
            "event_type": row[0],
            "plan_code": row[1],
            "policy_snapshot": row[2] if isinstance(row[2], dict) else json.loads(row[2]),
            "created_at": row[3],
        }
        for row in rows
    ]
