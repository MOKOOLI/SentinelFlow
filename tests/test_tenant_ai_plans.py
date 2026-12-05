import pytest

from sentinelflow.tenant_access import Role
from sentinelflow.tenant_context import TenantContext
from sentinelflow.tenant_ai_plans import (
    PLAN_PRESETS,
    PlanPolicyError,
    TenantAIPlan,
    configured_model_catalog,
    get_tenant_ai_plan,
    update_tenant_ai_plan,
    validate_plan,
)


CATALOG = ("gpt-4.1-mini", "gpt-4.1")
TENANT = "10000000-0000-4000-8000-000000000001"
USER = "20000000-0000-4000-8000-000000000001"


def test_presets_are_documented_quota_templates_not_prices():
    assert PLAN_PRESETS["pilot"]["max_requests"] == 20
    assert PLAN_PRESETS["team"]["token_budget_30d"] == 1_000_000
    assert PLAN_PRESETS["enterprise"]["max_concurrent"] == 10


def test_validate_plan_requires_server_approved_models():
    plan = validate_plan(
        plan_code="team", max_requests=200, window_seconds=3600,
        token_budget_30d=1_000_000, max_concurrent=3,
        external_ai_enabled=True, allowed_models=["gpt-4.1-mini"], model_catalog=CATALOG,
    )
    assert plan.allowed_models == ("gpt-4.1-mini",)
    with pytest.raises(PlanPolicyError, match="server-approved"):
        validate_plan(
            plan_code="team", max_requests=200, window_seconds=3600,
            token_budget_30d=1_000_000, max_concurrent=3,
            external_ai_enabled=True, allowed_models=["unlisted-model"], model_catalog=CATALOG,
        )


def test_external_ai_cannot_be_enabled_without_allowlisted_model():
    with pytest.raises(PlanPolicyError, match="At least one"):
        validate_plan(
            plan_code="pilot", max_requests=20, window_seconds=3600,
            token_budget_30d=100_000, max_concurrent=1,
            external_ai_enabled=True, allowed_models=[], model_catalog=CATALOG,
        )


@pytest.mark.parametrize("kwargs", [
    {"max_requests": 0},
    {"window_seconds": 30},
    {"token_budget_30d": 100_000_001},
    {"max_concurrent": 101},
])
def test_quota_hard_ceilings(kwargs):
    values = dict(
        plan_code="custom", max_requests=10, window_seconds=3600,
        token_budget_30d=100_000, max_concurrent=1,
        external_ai_enabled=False, allowed_models=[], model_catalog=CATALOG,
    )
    values.update(kwargs)
    with pytest.raises(PlanPolicyError):
        validate_plan(**values)


class FakeConnection:
    def __init__(self):
        self.calls = []
    def execute(self, query, params=()):
        self.calls.append((query, params))
        class Result:
            def fetchone(self):
                return None
            def fetchall(self):
                return []
        return Result()


def test_only_owner_can_update_plan():
    conn = FakeConnection()
    context = TenantContext(USER, TENANT, Role.ADMIN)
    plan = TenantAIPlan("pilot", 20, 3600, 100_000, 1, False, ())
    with pytest.raises(PlanPolicyError, match="Owner"):
        update_tenant_ai_plan(conn, context, plan)
    assert not conn.calls


def test_owner_update_is_tenant_scoped_and_audited():
    conn = FakeConnection()
    context = TenantContext(USER, TENANT, Role.OWNER)
    plan = TenantAIPlan("pilot", 20, 3600, 100_000, 1, False, ())
    update_tenant_ai_plan(conn, context, plan)
    assert len(conn.calls) == 3
    assert any("set_config('app.user_id'" in sql for sql, _ in conn.calls)
    assert any("INSERT INTO public.sf_tenant_ai_plans" in sql for sql, _ in conn.calls)
    assert any("INSERT INTO public.sf_tenant_ai_plan_events" in sql for sql, _ in conn.calls)


def test_missing_plan_is_fail_closed_for_external_ai():
    conn = FakeConnection()
    context = TenantContext(USER, TENANT, Role.OWNER)
    assert get_tenant_ai_plan(conn, context) is None


def test_model_catalog_is_bounded():
    assert configured_model_catalog({"SENTINELFLOW_AI_MODEL_CATALOG": "gpt-4.1-mini, gpt-4.1"}) == CATALOG
    with pytest.raises(PlanPolicyError):
        configured_model_catalog({"SENTINELFLOW_AI_MODEL_CATALOG": ""})
