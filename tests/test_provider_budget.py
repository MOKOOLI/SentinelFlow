import threading

import pytest

from sentinelflow.provider_budget import (
    BudgetGuardError,
    BudgetPolicy,
    InMemoryBudgetGuard,
)


def test_policy_defaults_and_environment_overrides():
    defaults = BudgetPolicy.from_env({})
    assert defaults.max_requests == 20
    assert defaults.window_seconds == 3600
    assert defaults.token_budget_30d == 100_000
    assert defaults.max_concurrent == 1

    configured = BudgetPolicy.from_env({
        "SENTINELFLOW_AI_MAX_REQUESTS": "5",
        "SENTINELFLOW_AI_RATE_WINDOW_SECONDS": "120",
        "SENTINELFLOW_AI_TOKEN_BUDGET_30D": "5000",
        "SENTINELFLOW_AI_MAX_CONCURRENT": "2",
    })
    assert configured == BudgetPolicy(5, 120, 5000, 2)


@pytest.mark.parametrize("env", [
    {"SENTINELFLOW_AI_MAX_REQUESTS": "0"},
    {"SENTINELFLOW_AI_RATE_WINDOW_SECONDS": "90000"},
    {"SENTINELFLOW_AI_TOKEN_BUDGET_30D": "not-a-number"},
    {"SENTINELFLOW_AI_MAX_CONCURRENT": "101"},
])
def test_invalid_or_unsafe_policy_is_rejected(env):
    with pytest.raises(BudgetGuardError):
        BudgetPolicy.from_env(env)


def test_request_rate_limit_is_enforced_and_window_expires():
    now = [1000.0]
    guard = InMemoryBudgetGuard(clock=lambda: now[0])
    policy = BudgetPolicy(max_requests=2, window_seconds=60, token_budget_30d=5000, max_concurrent=2)
    first = guard.reserve("tenant-a", 100, policy)
    guard.settle(first, 80)
    second = guard.reserve("tenant-a", 100, policy)
    guard.settle(second, 90)
    with pytest.raises(BudgetGuardError, match="rate limit"):
        guard.reserve("tenant-a", 100, policy)
    now[0] += 61
    third = guard.reserve("tenant-a", 100, policy)
    guard.settle(third, 70)


def test_token_budget_counts_completed_and_pending_reservations():
    guard = InMemoryBudgetGuard(clock=lambda: 100.0)
    policy = BudgetPolicy(max_requests=10, window_seconds=60, token_budget_30d=1000, max_concurrent=3)
    reservation = guard.reserve("tenant-a", 600, policy)
    with pytest.raises(BudgetGuardError, match="budget"):
        guard.reserve("tenant-a", 401, policy)
    guard.settle(reservation, 550)
    second = guard.reserve("tenant-a", 450, policy)
    guard.settle(second, 400)
    with pytest.raises(BudgetGuardError, match="budget"):
        guard.reserve("tenant-a", 100, policy)


def test_concurrency_limit_and_release_after_settlement():
    guard = InMemoryBudgetGuard(clock=lambda: 100.0)
    policy = BudgetPolicy(max_requests=10, window_seconds=60, token_budget_30d=5000, max_concurrent=1)
    first = guard.reserve("tenant-a", 500, policy)
    with pytest.raises(BudgetGuardError, match="concurrency"):
        guard.reserve("tenant-a", 100, policy)
    guard.settle(first)
    assert guard.snapshot("tenant-a", policy)["active_requests"] == 0


def test_tenants_have_isolated_budgets():
    guard = InMemoryBudgetGuard(clock=lambda: 100.0)
    policy = BudgetPolicy(max_requests=1, window_seconds=60, token_budget_30d=500, max_concurrent=1)
    first = guard.reserve("tenant-a", 400, policy)
    second = guard.reserve("tenant-b", 400, policy)
    guard.settle(first)
    guard.settle(second)
    assert guard.snapshot("tenant-a", policy)["tokens_used_30d"] == 400
    assert guard.snapshot("tenant-b", policy)["tokens_used_30d"] == 400


def test_concurrent_reservations_are_atomic():
    guard = InMemoryBudgetGuard(clock=lambda: 100.0)
    policy = BudgetPolicy(max_requests=10, window_seconds=60, token_budget_30d=5000, max_concurrent=1)
    outcomes = []

    def attempt():
        try:
            outcomes.append(guard.reserve("tenant-a", 100, policy))
        except BudgetGuardError:
            outcomes.append("blocked")

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(value != "blocked" for value in outcomes) == 1
