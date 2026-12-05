"""Portable audit certificate generation from independently verified evidence."""
from __future__ import annotations

import hashlib
import html
import io
import json
from datetime import datetime, timezone
from typing import Any, Mapping

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .integrity import verify_hash_chain


def build_audit_certificate(
    chain: Mapping[str, Any],
    receipt: Mapping[str, Any],
    *,
    issued_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build a privacy-minimized certificate only from verified, confirmed evidence."""
    chain_result = verify_hash_chain(chain)
    if not chain_result["valid"]:
        raise ValueError("Cannot issue a certificate for an invalid audit chain.")
    if receipt.get("verified") is not True or receipt.get("status") != "confirmed":
        raise ValueError("A confirmed, verified on-chain receipt is required.")
    chain_root = str(chain.get("chain_root", "")).lower().removeprefix("0x")
    receipt_root = str(receipt.get("anchored_root", "")).lower().removeprefix("0x")
    if not chain_root or chain_root != receipt_root:
        raise ValueError("Receipt root does not match the verified local audit chain.")
    if receipt.get("event_verified") is not True:
        raise ValueError("A verified registry event is required.")
    if receipt.get("canonical_block_verified") is not True:
        raise ValueError("A canonical receipt block is required.")
    if receipt.get("storage_matches") is not True:
        raise ValueError("Current contract storage must match the receipt root.")

    issued = issued_at_utc or datetime.now(timezone.utc).isoformat()
    evidence = {
        "certificate_schema": "sentinelflow.audit-certificate.v1",
        "issued_at_utc": issued,
        "network": str(receipt.get("network", "Base Sepolia")),
        "chain_id": int(receipt["chain_id"]),
        "contract_address": str(receipt["contract_address"]).lower(),
        "batch_id": str(receipt["batch_id"]).lower(),
        "audit_algorithm": "SHA-256",
        "audit_entry_count": int(chain["entry_count"]),
        "audit_root": "0x" + chain_root,
        "transaction_hash": str(receipt["transaction_hash"]).lower(),
        "block_number": int(receipt["block_number"]),
        "block_hash": str(receipt["block_hash"]).lower(),
        "confirmations": int(receipt["confirmations"]),
        "required_confirmations": int(receipt["required_confirmations"]),
        "checks": {
            "local_hash_chain": True,
            "transaction_success": True,
            "registry_event": True,
            "canonical_block": True,
            "contract_storage_match": True,
            "confirmation_threshold": True,
        },
        "privacy_scope": "opaque batch identifier and cryptographic commitments only; no source events or customer content",
        "verification_scope": "single-RPC read-only verification; not a cryptographic inclusion proof or absolute finality guarantee",
    }
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {**evidence, "certificate_fingerprint_sha256": hashlib.sha256(canonical.encode("ascii")).hexdigest()}


def certificate_json(certificate: Mapping[str, Any]) -> bytes:
    return (json.dumps(certificate, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")


def certificate_pdf(certificate: Mapping[str, Any]) -> bytes:
    """Render a compact PDF certificate; values are escaped as plain text."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=17 * mm, bottomMargin=17 * mm,
        title="SentinelFlow Audit Certificate",
        author="SentinelFlow",
    )
    styles = getSampleStyleSheet()
    title = ParagraphStyle(
        "CertificateTitle", parent=styles["Title"], alignment=TA_CENTER,
        textColor=colors.HexColor("#123047"), fontSize=20, spaceAfter=5 * mm,
    )
    subtitle = ParagraphStyle(
        "CertificateSubtitle", parent=styles["Normal"], alignment=TA_CENTER,
        textColor=colors.HexColor("#287d83"), fontSize=9, spaceAfter=9 * mm,
    )
    body = ParagraphStyle("CertificateBody", parent=styles["BodyText"], fontSize=8, leading=11)
    story = [
        Paragraph("SENTINELFLOW", title),
        Paragraph("BLOCKCHAIN AUDIT CERTIFICATE · VERIFIED EVIDENCE", subtitle),
        Paragraph("This certificate records a successful read-only verification of an audit commitment.", body),
        Spacer(1, 5 * mm),
    ]
    rows = [["Evidence field", "Verified value"]]
    fields = [
        ("Certificate fingerprint (SHA-256)", "certificate_fingerprint_sha256"),
        ("Issued (UTC)", "issued_at_utc"),
        ("Network / chain ID", None),
        ("Registry contract", "contract_address"),
        ("Opaque batch ID", "batch_id"),
        ("Audit entries", "audit_entry_count"),
        ("Audit root (SHA-256)", "audit_root"),
        ("Transaction hash", "transaction_hash"),
        ("Block number", "block_number"),
        ("Block hash", "block_hash"),
        ("Confirmations", None),
    ]
    for label, key in fields:
        if key:
            value = certificate.get(key, "")
        elif label == "Network / chain ID":
            value = f"{certificate.get('network')} / {certificate.get('chain_id')}"
        else:
            value = f"{certificate.get('confirmations')} / {certificate.get('required_confirmations')}"
        rows.append([Paragraph(html.escape(label), body), Paragraph(html.escape(str(value)), body)])
    table = Table(rows, colWidths=[57 * mm, 115 * mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17364a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#edf3f6")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd7df")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([table, Spacer(1, 7 * mm)])
    story.append(Paragraph(
        "<b>Scope and limitations</b><br/>"
        + html.escape(str(certificate.get("verification_scope", "")))
        + "<br/><br/>"
        + html.escape(str(certificate.get("privacy_scope", "")))
        + "<br/><br/>This document is an evidence summary, not a third-party security audit, "
        "formal cryptographic inclusion proof, or guarantee of absolute finality.",
        body,
    ))
    doc.build(story)
    return buffer.getvalue()
