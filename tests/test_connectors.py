import hashlib
import hmac

from sentinelflow.connectors import (
    event_reference,
    expected_webhook_signature,
    payload_digest,
    validate_event_id,
    verify_webhook_signature,
)


def test_event_id_is_strictly_validated():
    assert validate_event_id("crm:evt-001")
    assert not validate_event_id("../bad")
    assert not validate_event_id("x" * 129)
    assert not validate_event_id("")


def test_webhook_signature_binds_timestamp_event_id_and_body():
    secret = "test-secret"
    timestamp = "1796472000"
    event_id = "crm:evt-001"
    body = b'{"ticket_id":"SYN-1"}'
    signature = expected_webhook_signature(secret, timestamp, event_id, body)
    assert verify_webhook_signature(
        secret=secret, timestamp=timestamp, event_id=event_id,
        raw_body=body, signature=signature, now=1796472000,
    )
    assert not verify_webhook_signature(
        secret=secret, timestamp=timestamp, event_id="crm:evt-002",
        raw_body=body, signature=signature, now=1796472000,
    )
    assert not verify_webhook_signature(
        secret=secret, timestamp=timestamp, event_id=event_id,
        raw_body=body + b" ", signature=signature, now=1796472000,
    )


def test_expired_webhook_timestamp_is_rejected():
    signature = expected_webhook_signature("secret", "1000", "evt-1", b"{}")
    assert not verify_webhook_signature(
        secret="secret", timestamp="1000", event_id="evt-1",
        raw_body=b"{}", signature=signature, now=1400, tolerance_seconds=300,
    )


def test_ticket_references_and_event_ids_are_not_stored_in_cleartext():
    ref = event_reference("workspace-a", "crm:customer-123")
    digest = payload_digest(b'{"customer":"Private Name"}')
    assert len(ref) == 64 and "customer-123" not in ref
    assert len(digest) == 64
    assert digest == hashlib.sha256(b'{"customer":"Private Name"}').hexdigest()
