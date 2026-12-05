"""Tenant-scoped AI request guard.

The bundled in-memory implementation is intentionally process-local. It is
suitable for a single-process pilot and tests, not a multi-worker production
deployment. A shared atomic store (for example Postgres advisory transactions or
Redis) is required before horizontal scaling.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from math import ceil
from typing import Callable
from uuid import uuid4


class BudgetGuardError(ValueError):
    """Raised when an AI request exceeds configured tenant limits."""


@dataclass(frozen=True, slots=True)
class BudgetPolicy:
    max_requests: int = 20
    window_seconds: int = 3600
    token_budget_30d: int = 100_000
    max_concurrent: int = 1

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "BudgetPolicy":
        values = os.environ if environ is None else environ
        names = {
            "max_requests": ("SENTINELFLOW_AI_MAX_REQUESTS", 20),
            "window_seconds": ("SENTINELFLOW_AI_RATE_WINDOW_SECONDS", 3600),
            "token_budget_30d": ("SENTINELFLOW_AI_TOKEN_BUDGET_30D", 100_000),
            "max_concurrent": ("SENTINELFLOW_AI_MAX_CONCURRENT", 1),
        }
        parsed = {}
        for field, (env_name, default) in names.items():
            raw = values.get(env_name, str(default)).strip()
            try:
                number = int(raw)
            except (TypeError, ValueError) as exc:
                raise BudgetGuardError(f"Invalid server configuration for {env_name}.") from exc
            if number <= 0:
                raise BudgetGuardError(f"{env_name} must be a positive integer.")
            parsed[field] = number
        if parsed["window_seconds"] > 86_400:
            raise BudgetGuardError("Rate-limit window cannot exceed 24 hours.")
        if parsed["max_requests"] > 10_000 or parsed["token_budget_30d"] > 100_000_000:
            raise BudgetGuardError("Configured AI budget exceeds the supported safety ceiling.")
        if parsed["max_concurrent"] > 100:
            raise BudgetGuardError("Configured concurrency exceeds the supported safety ceiling.")
        return cls(**parsed)


@dataclass(frozen=True, slots=True)
class BudgetReservation:
    reservation_id: str
    tenant_key: str
    reserved_tokens: int
    created_at: float


class InMemoryBudgetGuard:
    """Atomic per-process rolling-window limiter and token reservation ledger."""

    _RETENTION_SECONDS = 30 * 24 * 60 * 60

    def __init__(self, clock: Callable[[], float] | None = None):
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._completed: dict[str, list[tuple[float, int]]] = {}
        self._pending: dict[str, BudgetReservation] = {}

    def reserve(
        self,
        tenant_key: str,
        estimated_tokens: int,
        policy: BudgetPolicy,
    ) -> BudgetReservation:
        if not isinstance(tenant_key, str) or not tenant_key.strip():
            raise BudgetGuardError("A verified tenant context is required.")
        if not isinstance(estimated_tokens, int) or estimated_tokens <= 0:
            raise BudgetGuardError("A positive token reservation is required.")
        if estimated_tokens > policy.token_budget_30d:
            raise BudgetGuardError("This request exceeds the configured 30-day token budget.")

        now = self._clock()
        with self._lock:
            events = self._completed.setdefault(tenant_key, [])
            events[:] = [
                (stamp, tokens)
                for stamp, tokens in events
                if now - stamp < self._RETENTION_SECONDS
            ]
            completed_requests = sum(
                1 for stamp, _ in events if now - stamp < policy.window_seconds
            )
            pending = [
                item for item in self._pending.values()
                if item.tenant_key == tenant_key
            ]
            pending_requests = sum(
                1 for item in pending if now - item.created_at < policy.window_seconds
            )
            if completed_requests + pending_requests >= policy.max_requests:
                raise BudgetGuardError("Tenant AI request rate limit reached. Try again later.")
            if len(pending) >= policy.max_concurrent:
                raise BudgetGuardError("Tenant AI concurrency limit reached. Wait for the active request.")
            committed_tokens = sum(tokens for _, tokens in events)
            reserved_tokens = sum(item.reserved_tokens for item in pending)
            if committed_tokens + reserved_tokens + estimated_tokens > policy.token_budget_30d:
                raise BudgetGuardError("Tenant 30-day AI token budget is exhausted.")

            reservation = BudgetReservation(
                reservation_id=uuid4().hex,
                tenant_key=tenant_key,
                reserved_tokens=estimated_tokens,
                created_at=now,
            )
            self._pending[reservation.reservation_id] = reservation
            return reservation

    def settle(self, reservation: BudgetReservation, actual_tokens: int | None = None) -> None:
        """Finalize a reservation. Unknown usage conservatively charges the estimate."""
        with self._lock:
            current = self._pending.pop(reservation.reservation_id, None)
            if current is None or current != reservation:
                raise BudgetGuardError("AI budget reservation is no longer active.")
            charged = reservation.reserved_tokens
            if isinstance(actual_tokens, int) and not isinstance(actual_tokens, bool) and actual_tokens >= 0:
                charged = actual_tokens
            self._completed.setdefault(reservation.tenant_key, []).append(
                (self._clock(), charged)
            )

    def snapshot(self, tenant_key: str, policy: BudgetPolicy) -> dict[str, int]:
        now = self._clock()
        with self._lock:
            events = [
                (stamp, tokens)
                for stamp, tokens in self._completed.get(tenant_key, [])
                if now - stamp < self._RETENTION_SECONDS
            ]
            pending = [
                item for item in self._pending.values()
                if item.tenant_key == tenant_key
            ]
            return {
                "requests_in_window": sum(
                    1 for stamp, _ in events if now - stamp < policy.window_seconds
                ) + sum(1 for item in pending if now - item.created_at < policy.window_seconds),
                "tokens_used_30d": sum(tokens for _, tokens in events),
                "tokens_reserved": sum(item.reserved_tokens for item in pending),
                "active_requests": len(pending),
            }


def estimate_analysis_token_budget(brief, output_token_cap: int = 900) -> int:
    """Conservative preflight reservation; never treated as actual provider usage."""
    from sentinelflow.investigation_gateway import _build_minimized_payload

    import json

    payload, _ = _build_minimized_payload(brief)
    input_estimate = ceil(len(json.dumps(payload, separators=(",", ":"), ensure_ascii=True)) / 4)
    fixed_prompt_allowance = 700
    return max(1, input_estimate + fixed_prompt_allowance + output_token_cap)


def actual_token_usage(result) -> int | None:
    if result.input_tokens is None or result.output_tokens is None:
        return None
    return result.input_tokens + result.output_tokens


# One process-local instance shared by Streamlit reruns in this worker.
budget_guard = InMemoryBudgetGuard()
