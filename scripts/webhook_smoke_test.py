#!/usr/bin/env python3
"""Send a synthetic signed ticket to a SentinelFlow webhook gateway.

Required environment:
  SENTINELFLOW_WEBHOOK_URL   Full /v1/webhooks/tickets URL
  SENTINELFLOW_WEBHOOK_SECRET  Shared signing secret

The script sends the same event twice to verify idempotent replay handling.
It prints response metadata only; it never prints the returned draft or ticket data.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid


def signed_headers(secret: str, event_id: str, timestamp: str, body: bytes) -> dict[str, str]:
    message = timestamp.encode("ascii") + b"." + event_id.encode("ascii") + b"." + body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-SentinelFlow-Event-Id": event_id,
        "X-SentinelFlow-Timestamp": timestamp,
        "X-SentinelFlow-Signature": f"sha256={digest}",
    }


def post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, dict]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status = response.status
            payload = json.loads(response.read().decode("utf-8"))
            return status, payload
    except urllib.error.HTTPError as error:
        # Only parse status and safe server detail; never echo request or response body.
        try:
            payload = json.loads(error.read().decode("utf-8"))
        except Exception:
            payload = {}
        return error.code, payload


def main() -> int:
    url = os.getenv("SENTINELFLOW_WEBHOOK_URL", "").strip()
    secret = os.getenv("SENTINELFLOW_WEBHOOK_SECRET", "").strip()
    if not url or not secret:
        print("Set SENTINELFLOW_WEBHOOK_URL and SENTINELFLOW_WEBHOOK_SECRET first.", file=sys.stderr)
        return 2
    if not url.startswith("https://"):
        print("Refusing to send a shared secret over a non-HTTPS URL.", file=sys.stderr)
        return 2

    event_id = f"smoke-{uuid.uuid4()}"
    timestamp = str(int(time.time()))
    ticket = {
        "ticket_id": f"DEMO-{uuid.uuid4().hex[:8]}",
        "customer": "Synthetic Demo Customer",
        "channel": "web",
        "subject": "Synthetic webhook smoke test",
        "message": "This is synthetic test content. Please classify and draft a response.",
        "status": "Open",
    }
    body = json.dumps(ticket, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = signed_headers(secret, event_id, timestamp, body)

    first_status, first = post(url, headers, body)
    print(f"Initial delivery: HTTP {first_status}; accepted={first.get('accepted')}; duplicate={first.get('duplicate')}")
    if first_status != 202 or first.get("accepted") is not True or first.get("duplicate") is not False:
        print("Initial delivery did not match the expected accepted-event contract.", file=sys.stderr)
        return 1
    governance = first.get("governance") or {}
    if governance.get("human_review_required") is not True or governance.get("can_send_automatically") is not False:
        print("Governance gate was not preserved in the webhook response.", file=sys.stderr)
        return 1

    replay_status, replay = post(url, headers, body)
    replay_header = replay.get("duplicate") is True
    print(f"Replay delivery: HTTP {replay_status}; duplicate={replay_header}")
    if replay_status != 202 or not replay_header:
        print("Replay was not safely recognized as a duplicate.", file=sys.stderr)
        return 1

    print("PASS: signed delivery, human-review gate, and idempotent replay verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
