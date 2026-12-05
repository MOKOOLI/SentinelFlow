"""Privacy-minimizing PostgreSQL persistence for workflow run metadata.

Only operational metadata is stored. Raw ticket content, customer names, drafts,
and stage summaries are deliberately excluded. Workspace scoping is a deployment
boundary, not a substitute for authenticated tenant isolation.
"""
from __future__ import annotations

import hashlib
import os
from typing import Any

import psycopg
from psycopg.rows import dict_row

_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS workflow_run_audit (
    workspace_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    replay_of TEXT,
    ticket_ref TEXT NOT NULL,
    started_at_utc TIMESTAMPTZ NOT NULL,
    completed_at_utc TIMESTAMPTZ NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed', 'failed')),
    stage_count INTEGER NOT NULL,
    stage_trace JSONB NOT NULL DEFAULT '[]'::jsonb,
    priority TEXT,
    intent TEXT,
    policy_id TEXT,
    draft_source TEXT,
    risk_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
    human_review_required BOOLEAN NOT NULL,
    can_send_automatically BOOLEAN NOT NULL,
    output_fingerprint TEXT,
    error_type TEXT,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, run_id)
)
"""

_INSERT_SQL = """
INSERT INTO workflow_run_audit (
    workspace_id, run_id, replay_of, ticket_ref, started_at_utc,
    completed_at_utc, duration_ms, status, stage_count, stage_trace,
    priority, intent, policy_id, draft_source, risk_flags,
    human_review_required, can_send_automatically, output_fingerprint, error_type
) VALUES (
    %(workspace_id)s, %(run_id)s, %(replay_of)s, %(ticket_ref)s,
    %(started_at_utc)s, %(completed_at_utc)s, %(duration_ms)s, %(status)s,
    %(stage_count)s, %(stage_trace)s::jsonb, %(priority)s, %(intent)s,
    %(policy_id)s, %(draft_source)s, %(risk_flags)s::jsonb,
    %(human_review_required)s, %(can_send_automatically)s,
    %(output_fingerprint)s, %(error_type)s
)
ON CONFLICT (workspace_id, run_id) DO NOTHING
"""


def _database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def _workspace_id() -> str:
    return os.getenv("SENTINELFLOW_WORKSPACE_ID", "portfolio-demo").strip() or "portfolio-demo"


def _connect(database_url: str | None = None):
    url = (database_url or _database_url()).strip()
    if not url:
        raise RuntimeError("DATABASE_URL is not configured.")
    return psycopg.connect(url, connect_timeout=5, row_factory=dict_row)


def database_status() -> dict[str, Any]:
    """Return a safe health result without exposing connection details."""
    if not _database_url():
        return {"configured": False, "available": False, "workspace_id": _workspace_id()}
    try:
        with _connect() as conn:
            conn.execute("SELECT 1")
        return {"configured": True, "available": True, "workspace_id": _workspace_id()}
    except Exception as exc:
        return {
            "configured": True,
            "available": False,
            "workspace_id": _workspace_id(),
            "error_type": type(exc).__name__,
        }


def persist_observed_run(record: Any, *, database_url: str | None = None) -> dict[str, Any]:
    """Persist metadata only; failures never interrupt the support workflow."""
    url = (database_url or _database_url()).strip()
    if not url:
        return {"status": "disabled"}
    workspace_id = _workspace_id()
    ticket_ref = hashlib.sha256(
        f"{workspace_id}:{record.ticket_id}".encode("utf-8")
    ).hexdigest()
    stage_trace = [
        {"agent": str(stage.get("agent", "")), "status": str(stage.get("status", ""))}
        for stage in record.stage_trace
    ]
    payload = {
        "workspace_id": workspace_id,
        "run_id": record.run_id,
        "replay_of": record.replay_of,
        "ticket_ref": ticket_ref,
        "started_at_utc": record.started_at_utc,
        "completed_at_utc": record.completed_at_utc,
        "duration_ms": record.duration_ms,
        "status": record.status,
        "stage_count": record.stage_count,
        "stage_trace": __import__("json").dumps(stage_trace),
        "priority": record.priority,
        "intent": record.intent,
        "policy_id": record.policy_id,
        "draft_source": record.draft_source,
        "risk_flags": __import__("json").dumps(list(record.risk_flags)),
        "human_review_required": record.human_review_required,
        "can_send_automatically": record.can_send_automatically,
        "output_fingerprint": record.output_fingerprint,
        "error_type": record.error_type,
    }
    try:
        with _connect(url) as conn:
            conn.execute(_TABLE_SQL)
            conn.execute(_INSERT_SQL, payload)
        return {"status": "persisted", "workspace_id": workspace_id}
    except Exception as exc:
        return {"status": "error", "error_type": type(exc).__name__}


def list_recent_runs(limit: int = 100) -> list[dict[str, Any]]:
    """Return metadata for the configured workspace, newest first."""
    if not _database_url():
        return []
    safe_limit = max(1, min(int(limit), 500))
    try:
        with _connect() as conn:
            conn.execute(_TABLE_SQL)
            rows = conn.execute(
                """
                SELECT run_id, replay_of, ticket_ref, started_at_utc,
                       completed_at_utc, duration_ms, status, stage_count,
                       stage_trace, priority, intent, policy_id, draft_source,
                       risk_flags, human_review_required, can_send_automatically,
                       output_fingerprint, error_type
                FROM workflow_run_audit
                WHERE workspace_id = %s
                ORDER BY created_at_utc DESC
                LIMIT %s
                """,
                (_workspace_id(), safe_limit),
            ).fetchall()
        return [dict(row) for row in rows]
    except Exception:
        return []
