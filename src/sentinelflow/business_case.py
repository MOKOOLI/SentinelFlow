"""Assumption-based capacity scenario calculations.

These calculations estimate potential capacity release only; they are not
measured productivity outcomes, customer results, or financial ROI.
"""
from __future__ import annotations


def estimate_capacity_hours(
    daily_volume: float,
    workdays_per_year: float,
    minutes_released_per_ticket: float,
    eligible_share_percent: float,
) -> float:
    """Return illustrative annual agent hours released under explicit assumptions."""
    values = (
        daily_volume,
        workdays_per_year,
        minutes_released_per_ticket,
        eligible_share_percent,
    )
    if any(value < 0 for value in values):
        raise ValueError("Scenario assumptions cannot be negative.")
    if eligible_share_percent > 100:
        raise ValueError("Eligible share must be between 0 and 100.")
    return (
        daily_volume
        * workdays_per_year
        * minutes_released_per_ticket
        * (eligible_share_percent / 100)
        / 60
    )
