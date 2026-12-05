"""Executive security report PDF rendering from a verified evidence package."""
from __future__ import annotations

from collections import Counter
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether,
)

from sentinelflow.evidence_pack import verify_evidence_pack


NAVY = colors.HexColor("#102236")
TEAL = colors.HexColor("#087E8B")
MUTED = colors.HexColor("#536779")
PALE = colors.HexColor("#EAF1F5")


def build_executive_report(pack: dict[str, Any]) -> bytes:
    """Render a concise management PDF from a verified, privacy-minimized pack."""
    if not verify_evidence_pack(pack):
        raise ValueError("Evidence package digest is invalid.")
    if pack.get("schema_version") != "sentinelflow.evidence-pack.v1":
        raise ValueError("Unsupported evidence package schema.")

    cases = pack.get("risk_cases", [])
    events = pack.get("audit_events", [])
    if not isinstance(cases, list) or not isinstance(events, list):
        raise ValueError("Evidence package collections are invalid.")

    severity = Counter(str(case.get("severity", "unknown")).lower() for case in cases)
    status = Counter(str(case.get("status", "unknown")).lower() for case in cases)
    event_types = Counter(str(event.get("event_type", "unknown")) for event in events)
    active = sum(str(case.get("status", "")).lower() not in {"resolved", "false_positive"} for case in cases)
    high_active = sum(
        str(case.get("status", "")).lower() not in {"resolved", "false_positive"}
        and str(case.get("severity", "")).lower() == "high"
        for case in cases
    )
    avg_score = (
        sum(int(case.get("risk_score", 0)) for case in cases) / len(cases)
        if cases else 0
    )

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=17 * mm, leftMargin=17 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="SentinelFlow Executive Security Report",
        author="SentinelFlow",
        subject="Privacy-minimized operational security summary",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=22, leading=27, textColor=NAVY, alignment=TA_LEFT, spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="Section", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=12, leading=15, textColor=TEAL, spaceBefore=12, spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        name="SmallMuted", parent=styles["BodyText"], fontSize=8,
        leading=11, textColor=MUTED,
    ))
    styles.add(ParagraphStyle(
        name="BodyCompact", parent=styles["BodyText"], fontSize=9,
        leading=13, textColor=NAVY,
    ))

    story = [
        Paragraph("SENTINELFLOW", styles["SmallMuted"]),
        Paragraph("Executive Security Report", styles["ReportTitle"]),
        Paragraph(
            "Operational snapshot · Generated (UTC): " + str(pack["generated_at_utc"]),
            styles["SmallMuted"],
        ),
        Spacer(1, 7 * mm),
    ]

    scope = pack["scope"]
    kpis = [
        ["AUDIT EVENTS", "RISK CASES", "ACTIVE CASES", "ACTIVE HIGH"],
        [
            str(len(events)), str(len(cases)), str(active), str(high_active),
        ],
    ]
    kpi_table = Table(kpis, colWidths=[42 * mm] * 4, rowHeights=[9 * mm, 13 * mm])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALE),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("TEXTCOLOR", (0, 1), (-1, 1), NAVY),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 7),
        ("FONTSIZE", (0, 1), (-1, 1), 18),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#C7D6E0")),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.white),
    ]))
    story.extend([kpi_table, Spacer(1, 3 * mm)])

    story.append(Paragraph("Risk posture", styles["Section"]))
    risk_rows = [["Severity", "Cases"], ["High", str(severity.get("high", 0))],
                 ["Medium", str(severity.get("medium", 0))],
                 ["Low", str(severity.get("low", 0))],
                 ["Other / unknown", str(sum(v for k, v in severity.items() if k not in {"high", "medium", "low"}))]]
    status_rows = [["Case status", "Cases"]] + [
        [label.replace("_", " ").title(), str(status.get(label, 0))]
        for label in ("open", "investigating", "resolved", "false_positive")
    ]
    risk_table = Table(risk_rows, colWidths=[42 * mm, 20 * mm])
    status_table = Table(status_rows, colWidths=[42 * mm, 20 * mm])
    for table in (risk_table, status_table):
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("TEXTCOLOR", (0, 1), (-1, -1), NAVY),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D4DFE6")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
    summary_table = Table([[risk_table, status_table]], colWidths=[80 * mm, 80 * mm])
    summary_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.extend([summary_table, Spacer(1, 2 * mm)])
    story.append(Paragraph(
        f"Average recorded risk score: {avg_score:.1f} / 100. "
        "Scores are deterministic rule outputs and should be interpreted with the underlying evidence.",
        styles["BodyCompact"],
    ))

    story.append(Paragraph("Recorded security activity", styles["Section"]))
    event_rows = [["Event category", "Records"]]
    for event_type, count in sorted(event_types.items(), key=lambda item: (-item[1], item[0]))[:10]:
        event_rows.append([event_type.replace("_", " ").title(), str(count)])
    if len(event_rows) == 1:
        event_rows.append(["No events in this snapshot", "0"])
    event_table = Table(event_rows, colWidths=[120 * mm, 25 * mm], repeatRows=1)
    event_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D4DFE6")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(event_table)

    story.append(Paragraph("Scope & limitations", styles["Section"]))
    story.append(Paragraph(
        f"Reporting window: {int(scope['period_days'])} days. "
        f"This bounded snapshot contains {len(events)} audit events and {len(cases)} risk cases; "
        "it is not a complete audit archive. Risk-case figures reflect the latest returned current-state "
        "records and are not filtered by the audit-event reporting period. Only records available to the "
        "tenant-scoped application queries are represented.",
        styles["BodyCompact"],
    ))
    story.append(Paragraph(
        "This report is an operational management aid, not a legal opinion, regulatory attestation, "
        "independent audit, or compliance certification. SHA-256 provides a payload integrity check only; "
        "it is not a digital signature, trusted timestamp, or blockchain proof.",
        styles["BodyCompact"],
    ))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "Privacy: customer messages, ticket content, free-text investigation notes, raw account identifiers, "
        "invitation tokens and credentials are excluded. The attached evidence package contains pseudonymous "
        "references and allowlisted metadata only.",
        styles["SmallMuted"],
    ))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("Evidence package SHA-256", styles["SmallMuted"]))
    story.append(Paragraph(pack["integrity"]["digest"], styles["SmallMuted"]))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#D4DFE6"))
        canvas.line(17 * mm, 12 * mm, A4[0] - 17 * mm, 12 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(17 * mm, 8 * mm, "SentinelFlow · Confidential operational summary")
        canvas.drawRightString(A4[0] - 17 * mm, 8 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
