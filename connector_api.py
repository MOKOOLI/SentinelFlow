"""Signed, provider-neutral ticket webhook gateway.

The endpoint runs the governed workflow and returns an editable draft to the
authenticated connector caller. It never sends customer-facing messages.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinelflow.agents import workflow_as_dict
from sentinelflow.engine import Ticket
from sentinelflow.observability import run_observed_workflow
from sentinelflow.connectors import (
    event_reference,
    payload_digest,
    validate_event_id,
    verify_webhook_signature,
)
from sentinelflow.stripe_billing import (
    StripeBillingError,
    normalize_verified_stripe_event,
    verify_stripe_signature,
)
from sentinelflow.stripe_webhook_worker import (
    StripeWebhookProcessingError,
    process_verified_stripe_event,
)

app = FastAPI(
    title="SentinelFlow Connector Gateway",
    version="0.1.0",
    description="Signed inbound ticket events with idempotent processing and mandatory human review.",
)

MAX_BODY_BYTES = 1_000_000


class TicketWebhook(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    ticket_id: str = Field(min_length=1, max_length=80)
    customer: str = Field(min_length=1, max_length=160)
    channel: str = Field(min_length=1, max_length=60)
    subject: str = Field(min_length=1, max_length=300)
    message: str = Field(min_length=1, max_length=5000)
    status: Literal["Open", "Approved", "Escalated"] = "Open"


def _workspace_id() -> str:
    return os.getenv("SENTINELFLOW_WORKSPACE_ID", "portfolio-showcase").strip() or "portfolio-showcase"


def _claim_event(event_id: str, raw_body: bytes) -> str:
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        raise HTTPException(status_code=503, detail="Persistent idempotency storage is not configured.")
    workspace_id = _workspace_id()
    event_ref = event_reference(workspace_id, event_id)
    digest = payload_digest(raw_body)
    try:
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_event_receipts (
                    workspace_id TEXT NOT NULL,
                    event_ref TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'processing' CHECK (status IN ('processing', 'completed', 'failed')),
                    received_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (workspace_id, event_ref)
                )
                """
            )
            inserted = conn.execute(
                """
                INSERT INTO connector_event_receipts (workspace_id, event_ref, payload_sha256)
                VALUES (%s, %s, %s)
                ON CONFLICT (workspace_id, event_ref) DO NOTHING
                RETURNING event_ref
                """,
                (workspace_id, event_ref, digest),
            ).fetchone()
            if inserted:
                return "new"
            existing = conn.execute(
                """
                SELECT payload_sha256, status FROM connector_event_receipts
                WHERE workspace_id = %s AND event_ref = %s
                """,
                (workspace_id, event_ref),
            ).fetchone()
            if existing and existing[0] == digest:
                if existing[1] == "failed":
                    conn.execute(
                        """
                        UPDATE connector_event_receipts SET status = 'processing', received_at_utc = NOW()
                        WHERE workspace_id = %s AND event_ref = %s
                        """,
                        (workspace_id, event_ref),
                    )
                    return "retry"
                if existing[1] == "processing":
                    return "processing"
                return "duplicate"
            raise HTTPException(status_code=409, detail="Event ID was already used with a different payload.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Idempotency store unavailable ({type(exc).__name__}).") from None


def _mark_event(event_id: str, status: str) -> None:
    if status not in {"completed", "failed"}:
        raise ValueError("Invalid connector receipt status.")
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        raise HTTPException(status_code=503, detail="Persistent idempotency storage is not configured.")
    workspace_id = _workspace_id()
    try:
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            conn.execute(
                """
                UPDATE connector_event_receipts SET status = %s
                WHERE workspace_id = %s AND event_ref = %s
                """,
                (status, workspace_id, event_reference(workspace_id, event_id)),
            )
    except Exception:
        # Never leak connection strings, SQL details, or provider exception text.
        raise HTTPException(status_code=503, detail="Could not update the webhook receipt state.") from None



def _persist_stripe_event(worker_database_url: str, event: dict) -> str:
    """Run synchronous PostgreSQL work outside the ASGI event loop."""
    with psycopg.connect(worker_database_url, connect_timeout=5) as conn:
        return process_verified_stripe_event(conn, event)


@app.post("/v1/webhooks/stripe", status_code=202)
async def ingest_stripe_event(
    request: Request,
    response: Response,
    stripe_signature: str = Header(default="", alias="Stripe-Signature"),
):
    """Verify and process a Stripe event through the isolated billing DB role."""
    webhook_secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    worker_database_url = os.getenv("BILLING_WORKER_DATABASE_URL", "").strip()
    if not webhook_secret:
        raise HTTPException(status_code=503, detail="Stripe webhook signing secret is not configured.")
    if not worker_database_url:
        raise HTTPException(status_code=503, detail="Isolated billing worker database is not configured.")
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json.")
    content_length = request.headers.get("content-length", "")
    if content_length.isdigit() and int(content_length) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Stripe payload exceeds the 1 MB limit.")

    chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Stripe payload exceeds the 1 MB limit.")
        chunks.append(chunk)
    raw_body = b"".join(chunks)
    if not verify_stripe_signature(
        raw_body=raw_body,
        signature_header=stripe_signature,
        secret=webhook_secret,
    ):
        raise HTTPException(status_code=401, detail="Stripe webhook signature is invalid or expired.")
    try:
        event = normalize_verified_stripe_event(raw_body)
    except StripeBillingError:
        raise HTTPException(status_code=422, detail="Stripe event does not match the supported billing contract.") from None

    try:
        outcome = await run_in_threadpool(_persist_stripe_event, worker_database_url, event)
    except StripeWebhookProcessingError as exc:
        # Retry only failures explicitly classified as transient by the worker.
        # Never expose the chained database exception or its connection details.
        if exc.retryable:
            raise HTTPException(status_code=503, detail="Stripe billing event could not be persisted; retry later.") from None
        raise HTTPException(status_code=422, detail="Stripe event was rejected by billing safeguards.") from None
    except Exception:
        raise HTTPException(status_code=503, detail="Stripe billing worker is temporarily unavailable.") from None

    if outcome == "duplicate":
        response.headers["X-SentinelFlow-Idempotent-Replay"] = "true"
    return {
        "accepted": True,
        "processed": outcome == "processed",
        "duplicate": outcome == "duplicate",
    }

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "sentinelflow-connector-gateway"}


@app.post("/v1/webhooks/tickets", status_code=202)
async def ingest_ticket(
    request: Request,
    response: Response,
    x_sentinelflow_event_id: str = Header(default="", alias="X-SentinelFlow-Event-Id"),
    x_sentinelflow_timestamp: str = Header(default="", alias="X-SentinelFlow-Timestamp"),
    x_sentinelflow_signature: str = Header(default="", alias="X-SentinelFlow-Signature"),
):
    secret = os.getenv("SENTINELFLOW_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Webhook signing secret is not configured.")
    if not validate_event_id(x_sentinelflow_event_id):
        raise HTTPException(status_code=400, detail="A valid X-SentinelFlow-Event-Id is required.")
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json.")
    chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Webhook payload exceeds the 1 MB limit.")
        chunks.append(chunk)
    raw_body = b"".join(chunks)
    if not verify_webhook_signature(
        secret=secret,
        timestamp=x_sentinelflow_timestamp,
        event_id=x_sentinelflow_event_id,
        raw_body=raw_body,
        signature=x_sentinelflow_signature,
    ):
        raise HTTPException(status_code=401, detail="Webhook signature is invalid or expired.")
    try:
        payload = TicketWebhook.model_validate_json(raw_body)
    except ValidationError:
        raise HTTPException(status_code=422, detail="Ticket payload does not match the connector contract.") from None

    receipt = _claim_event(x_sentinelflow_event_id, raw_body)
    if receipt == "duplicate":
        response.headers["X-SentinelFlow-Idempotent-Replay"] = "true"
        return {"accepted": True, "duplicate": True, "workflow": None}
    if receipt == "processing":
        raise HTTPException(
            status_code=409,
            detail="This event is already being processed; retry later.",
            headers={"Retry-After": "5"},
        )

    ticket = Ticket(
        ticket_id=payload.ticket_id,
        customer=payload.customer,
        channel=payload.channel,
        subject=payload.subject,
        message=payload.message,
        status=payload.status,
    )
    run_record, workflow = run_observed_workflow(ticket, api_key=None)
    if workflow is None:
        _mark_event(x_sentinelflow_event_id, "failed")
        raise HTTPException(status_code=500, detail="Workflow execution failed; inspect operational telemetry.")
    _mark_event(x_sentinelflow_event_id, "completed")
    return {
        "accepted": True,
        "duplicate": False,
        "received_at_utc": datetime.now(timezone.utc).isoformat(),
        "workflow": workflow_as_dict(workflow),
        "governance": {
            "human_review_required": run_record.human_review_required,
            "can_send_automatically": run_record.can_send_automatically,
            "run_id": run_record.run_id,
        },
    }
