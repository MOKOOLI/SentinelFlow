"""Safe, value-free integration readiness diagnostics."""
from __future__ import annotations

from collections.abc import Mapping


def build_readiness_report(
    env: Mapping[str, str],
    database: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Describe configuration presence without returning secrets or raw values."""
    database = database or {}
    checks = [
        {
            "name": "Neon database credentials",
            "key": "DATABASE_URL",
            "configured": bool(env.get("DATABASE_URL", "").strip()),
            "purpose": "Persistent workflow audit and webhook idempotency receipts",
        },
        {
            "name": "Webhook signing secret",
            "key": "SENTINELFLOW_WEBHOOK_SECRET",
            "configured": bool(env.get("SENTINELFLOW_WEBHOOK_SECRET", "").strip()),
            "purpose": "Authenticate signed inbound webhook requests",
        },
        {
            "name": "Workspace identifier",
            "key": "SENTINELFLOW_WORKSPACE_ID",
            "configured": bool(env.get("SENTINELFLOW_WORKSPACE_ID", "").strip()),
            "purpose": "Namespace pilot records; not authentication or tenant isolation",
        },
        {
            "name": "Webhook endpoint URL",
            "key": "SENTINELFLOW_WEBHOOK_URL",
            "configured": bool(env.get("SENTINELFLOW_WEBHOOK_URL", "").strip()),
            "purpose": "Target for the optional signed webhook smoke client",
        },
        {
            "name": "Optional LLM drafting key",
            "key": "OPENAI_API_KEY",
            "configured": bool(env.get("OPENAI_API_KEY", "").strip()),
            "purpose": "Optional response-draft assistance only",
        },
    ]
    db_configured = bool(database.get("configured"))
    db_available = bool(database.get("available"))
    return {
        "checks": checks,
        "database": {
            "configured": db_configured,
            "available": db_available,
            "error_type": str(database.get("error_type", "")) if database.get("error_type") else "",
        },
        "configured_count": sum(bool(item["configured"]) for item in checks),
        "total_count": len(checks),
        "ready_for_signed_webhook_smoke_test": (
            bool(env.get("DATABASE_URL", "").strip())
            and bool(env.get("SENTINELFLOW_WEBHOOK_SECRET", "").strip())
            and bool(env.get("SENTINELFLOW_WEBHOOK_URL", "").strip())
            and db_available
        ),
    }
