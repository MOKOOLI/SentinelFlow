"""Security primitives for provider-neutral signed ticket webhooks."""
from __future__ import annotations

import hashlib
import hmac
import re
import time

_EVENT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def validate_event_id(event_id: str) -> bool:
    return bool(_EVENT_ID.fullmatch(event_id or ""))


def payload_digest(raw_body: bytes) -> str:
    return hashlib.sha256(raw_body).hexdigest()


def event_reference(workspace_id: str, event_id: str) -> str:
    return hashlib.sha256(f"{workspace_id}:{event_id}".encode("utf-8")).hexdigest()


def expected_webhook_signature(
    secret: str, timestamp: str, event_id: str, raw_body: bytes
) -> str:
    signed = timestamp.encode("ascii") + b"." + event_id.encode("ascii") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    *,
    secret: str,
    timestamp: str,
    event_id: str,
    raw_body: bytes,
    signature: str,
    now: float | None = None,
    tolerance_seconds: int = 300,
) -> bool:
    if not secret or not validate_event_id(event_id):
        return False
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = time.time() if now is None else now
    if abs(current - sent_at) > tolerance_seconds:
        return False
    expected = expected_webhook_signature(secret, timestamp, event_id, raw_body)
    return hmac.compare_digest(expected, signature or "")
