"""Generate simulation incident reports in memory."""

from io import BytesIO
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


def generate_incident_pdf(incident):
    output = BytesIO()
    styles = getSampleStyleSheet()

    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        title="RDRS Incident Report",
        author="RDRS",
    )

    def safe(value):
        return escape(str(value)[:4000])

    story = [
        Paragraph(
            "RDRS | Security Incident Report",
            styles["Title"],
        ),
        Paragraph(
            "SIMULATION ONLY - NOT A CONFIRMED ATTACK",
            styles["Heading3"],
        ),
        Spacer(1, 18),
    ]

    fields = [
        ("Incident ID", incident["id"]),
        ("Timestamp", incident["timestamp"]),
        ("Severity", incident["severity"]),
        ("Threat score", incident["threat_score"]),
        ("Status", incident["status"]),
        ("Scope", incident["scope"]),
        ("Event count", incident["event_count"]),
        ("Last seen", incident["last_seen"]),
    ]

    rows = [
        [
            Paragraph(safe(label), styles["Normal"]),
            Paragraph(safe(value), styles["Normal"]),
        ]
        for label, value in fields
    ]

    table = Table(rows, colWidths=[130, 320])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5,
         colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
    ]))

    story.extend([
        table,
        Spacer(1, 20),
        Paragraph("Incident description", styles["Heading2"]),
        Paragraph(
            safe(incident["description"]),
            styles["BodyText"],
        ),
        Spacer(1, 20),
        Paragraph("Analyst recommendations", styles["Heading2"]),
        Paragraph(
            "Review the correlated indicators, validate the "
            "affected sandbox files, and investigate possible "
            "false positives. No automatic containment is enabled.",
            styles["BodyText"],
        ),
        Spacer(1, 20),
        Paragraph(
            "Generated: " +
            datetime.now(timezone.utc).isoformat(),
            styles["Normal"],
        ),
    ])

    document.build(story)
    return output.getvalue()
