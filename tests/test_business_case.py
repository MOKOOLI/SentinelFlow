import pytest

from sentinelflow.business_case import estimate_capacity_hours


def test_capacity_scenario_uses_all_explicit_assumptions():
    assert estimate_capacity_hours(120, 250, 2, 60) == pytest.approx(600)


def test_capacity_scenario_zero_minutes_has_no_capacity_effect():
    assert estimate_capacity_hours(120, 250, 0, 60) == 0


def test_capacity_scenario_rejects_negative_assumptions():
    with pytest.raises(ValueError, match="cannot be negative"):
        estimate_capacity_hours(120, 250, -1, 60)


def test_capacity_scenario_rejects_eligible_share_over_100_percent():
    with pytest.raises(ValueError, match="between 0 and 100"):
        estimate_capacity_hours(120, 250, 2, 101)
