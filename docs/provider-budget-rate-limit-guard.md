# Provider Budget & Rate Limit Guard

## Controls
- Tenant-scoped rolling request rate (default: 20 requests per hour).
- Tenant-scoped rolling 30-day token budget (default: 100,000 token units).
- Tenant-scoped concurrent request cap (default: 1).
- Atomic reservations before an external provider call; completed calls reconcile against provider-reported input/output tokens when available.
- If provider usage is unavailable or the request errors after reservation, the estimated reservation is charged conservatively.
- Requests that exceed any limit fail closed before the provider call.

## Configuration
Optional server environment variables:
- `SENTINELFLOW_AI_MAX_REQUESTS`
- `SENTINELFLOW_AI_RATE_WINDOW_SECONDS` (maximum 86,400)
- `SENTINELFLOW_AI_TOKEN_BUDGET_30D`
- `SENTINELFLOW_AI_MAX_CONCURRENT`

Defaults are conservative. Invalid values and values above hard safety ceilings are rejected. No environment variables are changed by this PR. Token units are not a monetary cost estimate; provider-specific pricing and currency are deliberately not assumed.

## Critical deployment limitation
The included store is thread-safe but process-local in-memory. It survives Streamlit reruns in one worker, but not process restarts and is not shared across multiple workers or replicas. It is suitable for local/single-worker pilots only. Before multi-worker production, replace it with a shared atomic store (e.g. Redis Lua or a Postgres transaction with row-level locking/advisory locks) and verify concurrency behavior across replicas. The UI/docs must not represent this implementation as a distributed hard budget.

## Safety
- Tenant key comes from verified tenant context, never a user-supplied form field.
- No API keys, prompts, model output, case data, or raw identity values are stored in the budget ledger.
- The budget check runs before the external call and is separate from analyst consent.
- No automatic retry, case mutation, containment action, Neon migration, or production configuration change.
