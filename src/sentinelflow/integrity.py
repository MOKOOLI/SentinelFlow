"""Privacy-minimizing, verifiable hash-chain export for audit metadata.

This is an off-chain integrity foundation. It does not write to a blockchain.
Only a chain root should ever be anchored on-chain; raw events stay off-chain.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

GENESIS_HASH = "0" * 64
_EVENT_TYPE = re.compile(r"[^a-zA-Z0-9._-]+")


def _canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _safe_event(event: Mapping[str, Any]) -> dict[str, str]:
    """Allowlist metadata fields; never copy notes, message text, names, or drafts."""
    occurred_at = str(event.get("occurred_at_utc") or event.get("time") or "").strip()
    if not occurred_at:
        raise ValueError("Audit event requires an occurrence timestamp.")
    event_type = _EVENT_TYPE.sub("_", str(event.get("event_type") or event.get("decision") or "event"))[:80]
    raw_ref = str(event.get("ticket_ref") or event.get("ticket") or "").strip()
    ticket_ref_hash = hashlib.sha256(raw_ref.encode("utf-8")).hexdigest() if raw_ref else ""
    return {
        "occurred_at_utc": occurred_at[:64],
        "event_type": event_type or "event",
        "ticket_ref_hash": ticket_ref_hash,
    }


def build_hash_chain(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Build a deterministic SHA-256 chain from privacy-minimized event metadata."""
    safe_events = [_safe_event(event) for event in events]
    safe_events.sort(key=lambda item: (item["occurred_at_utc"], item["event_type"], item["ticket_ref_hash"]))
    entries: list[dict[str, Any]] = []
    previous_hash = GENESIS_HASH
    for index, event in enumerate(safe_events):
        payload = {"index": index, **event, "previous_hash": previous_hash}
        event_hash = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
        entries.append({**payload, "event_hash": event_hash})
        previous_hash = event_hash
    return {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "entry_count": len(entries),
        "genesis_hash": GENESIS_HASH,
        "chain_root": previous_hash,
        "entries": entries,
        "anchoring": {
            "status": "not_anchored",
            "network": None,
            "transaction_id": None,
        },
    }


def verify_hash_chain(chain: Mapping[str, Any]) -> dict[str, Any]:
    """Recompute every link and the root; malformed chains fail closed."""
    try:
        if chain.get("algorithm") != "SHA-256" or chain.get("schema_version") != 1:
            return {"valid": False, "checked_entries": 0, "reason": "unsupported_schema"}
        entries = chain.get("entries")
        if not isinstance(entries, list) or len(entries) != int(chain.get("entry_count", -1)):
            return {"valid": False, "checked_entries": 0, "reason": "entry_count_mismatch"}
        previous_hash = GENESIS_HASH
        for index, entry in enumerate(entries):
            expected_payload = {
                "index": index,
                "occurred_at_utc": str(entry["occurred_at_utc"]),
                "event_type": str(entry["event_type"]),
                "ticket_ref_hash": str(entry["ticket_ref_hash"]),
                "previous_hash": previous_hash,
            }
            if entry.get("index") != index or entry.get("previous_hash") != previous_hash:
                return {"valid": False, "checked_entries": index, "reason": "chain_link_mismatch"}
            expected_hash = hashlib.sha256(_canonical_json(expected_payload).encode("utf-8")).hexdigest()
            if entry.get("event_hash") != expected_hash:
                return {"valid": False, "checked_entries": index, "reason": "event_hash_mismatch"}
            previous_hash = expected_hash
        if chain.get("chain_root") != previous_hash:
            return {"valid": False, "checked_entries": len(entries), "reason": "root_mismatch"}
        return {"valid": True, "checked_entries": len(entries), "reason": "verified"}
    except (KeyError, TypeError, ValueError):
        return {"valid": False, "checked_entries": 0, "reason": "malformed_chain"}
