# Webhook smoke test

This is an operator-run integration check for the provider-neutral SentinelFlow webhook gateway. It uses synthetic content only and verifies:

1. A correctly signed HTTPS delivery is accepted.
2. The response retains the mandatory human-review gate and never enables automatic sending.
3. Replaying the exact same event ID and payload is acknowledged as a duplicate without running the workflow again.

## Configure

Set these variables in the shell that will run the test:

- `SENTINELFLOW_WEBHOOK_URL`: the full HTTPS endpoint ending in `/v1/webhooks/tickets`.
- `SENTINELFLOW_WEBHOOK_SECRET`: the same shared secret configured on the gateway.

Do not paste secrets into chat, commit them, or place them in shell history. Use your platform's secret manager or a temporary secure environment injection.

## Run

From the repository root:

```bash
python scripts/webhook_smoke_test.py
```

The script uses only the Python standard library. It refuses non-HTTPS endpoints and prints response metadata only; it does not print the synthetic payload or returned response draft.

## Expected result

A successful run ends with:

```text
PASS: signed delivery, human-review gate, and idempotent replay verified.
```

A failure may indicate missing gateway configuration, an unavailable Neon idempotency store, a signature mismatch, or an unexpected response contract. Check Render application logs without copying secrets or customer content into issue reports.

This smoke test does not prove provider-specific CRM integration, tenant isolation, rate limiting, or production readiness. Use synthetic data only on the portfolio deployment.
