"""Stored-evidence reports. No remote requests, generated claims or persistent export files."""

import csv
import io
from datetime import datetime, timezone
from html import escape

from sqlalchemy import func, select

from app.agents.components import evidence_record
from app.agents.intelligence import (
    classify_risk,
    remediation_intelligence,
)
from app.db.models import Alert, Software, SoftwareMatch, SyncState, Vulnerability

MAX_DETAILS = 200


def report_data(session, owner_id=None):
    total = session.scalar(select(func.count()).select_from(Vulnerability)) or 0
    distribution = {
        severity or "UNKNOWN": count
        for severity, count in session.execute(
            select(Vulnerability.severity, func.count()).group_by(
                Vulnerability.severity
            )
        )
    }
    kev = (
        session.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.is_kev.is_(True))
        )
        or 0
    )
    # Global ordinal order matches the documented triage method; paginate/bound detail materialization.
    from sqlalchemy import case

    priority = case(
        (Vulnerability.is_kev.is_(True), 0),
        (Vulnerability.severity.in_(["CRITICAL", "HIGH"]), 1),
        (Vulnerability.severity.is_(None), 2),
        (Vulnerability.severity == "MEDIUM", 3),
        else_=4,
    )
    rows = list(
        session.scalars(
            select(Vulnerability)
            .order_by(priority, Vulnerability.published_at.desc(), Vulnerability.cve_id)
            .limit(MAX_DETAILS)
        )
    )
    details = []
    for row in rows:
        record = evidence_record(row)
        details.append(
            {
                "cve_id": row.cve_id,
                "description": row.description,
                "published_at": row.published_at,
                "risk": classify_risk(record).model_dump(),
                "remediation": remediation_intelligence(record).model_dump(),
                "references": [ref.model_dump() for ref in record.references],
            }
        )
    return {
        "generated_at": datetime.now(timezone.utc),
        "total_vulnerabilities": total,
        "severity_distribution": distribution,
        "known_exploited_stored": kev,
        "details_limit": MAX_DETAILS,
        "details_truncated": total > MAX_DETAILS,
        "vulnerabilities": details,
        "software": [
            {
                "id": item.id,
                "name": item.name,
                "vendor": item.vendor,
                "product": item.product,
                "installed_version": item.installed_version,
            }
            for item in session.scalars(
                select(Software)
                .where(Software.owner_id == owner_id)
                .order_by(Software.name)
                .limit(1000)
            )
        ],
        "matches": [
            {
                "software_id": item.software_id,
                "cve_id": item.cve_id,
                "status": item.status,
                "reason": item.reason,
            }
            for item in session.scalars(
                select(SoftwareMatch)
                .join(Software, Software.id == SoftwareMatch.software_id)
                .where(Software.owner_id == owner_id)
                .order_by(SoftwareMatch.software_id, SoftwareMatch.cve_id)
                .limit(2000)
            )
        ],
        "match_total": session.scalar(
            select(func.count())
            .select_from(SoftwareMatch)
            .join(Software, Software.id == SoftwareMatch.software_id)
            .where(Software.owner_id == owner_id)
        )
        or 0,
        "unread_alerts": session.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.is_read.is_(False), Alert.owner_id == owner_id)
        )
        or 0,
        "freshness": [
            {
                "source": item.source,
                "last_success_at": item.last_success_at,
                "watermark": item.watermark,
            }
            for item in session.scalars(select(SyncState))
        ],
        "limitations": [
            "Local stored subset, not the complete NVD catalog.",
            "Custom priorities are not CVSS scores. Environmental exposure remains unknown.",
            "Remediation includes only explicit stored actions; reference bodies were not fetched.",
            "Details capped at 200 CVEs and 2000 matches; totals cover all stored records.",
        ],
    }


def safe_cell(value):
    value = "" if value is None else str(value)
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(
        ("\t", "\r", "\n")
    ):
        value = "'" + value
    return value


def csv_report(data):
    out = io.StringIO(newline="")
    writer = csv.writer(out)

    def emit(*cells):
        writer.writerow([safe_cell(item) for item in cells])

    emit("VulnWatch AI - stored evidence report", data["generated_at"])
    emit("Total stored CVEs", data["total_vulnerabilities"])
    emit("Known exploited stored CVEs", data["known_exploited_stored"])
    emit("Detail cap", data["details_limit"], "truncated", data["details_truncated"])
    for severity, count in data["severity_distribution"].items():
        emit("Severity", severity, count)
    for freshness in data["freshness"]:
        emit(
            "Source freshness",
            freshness["source"],
            freshness["last_success_at"],
            freshness["watermark"],
        )
    emit(
        "Type",
        "Identifier",
        "Severity / version",
        "CVSS / status",
        "KEV",
        "Custom priority",
        "Description / reason",
        "Verified stored action",
        "References",
    )
    for row in data["vulnerabilities"]:
        risk = row["risk"]
        emit(
            "Vulnerability",
            row["cve_id"],
            risk["published_severity"],
            risk["cvss_score"],
            risk["known_exploitation"],
            risk["priority"],
            row["description"],
            row["remediation"]["guidance"],
            " | ".join(ref["url"] for ref in row["references"]),
        )
    for row in data["software"]:
        emit(
            "Software",
            row["name"],
            row["installed_version"],
            "unknown environmental exposure",
            "",
            "",
            f"{row['vendor'] or ''}/{row['product'] or ''}",
        )
    for row in data["matches"]:
        emit(
            "Match",
            row["cve_id"],
            row["software_id"],
            row["status"],
            "",
            "",
            row["reason"],
        )
    for note in data["limitations"]:
        emit("Limitation", note)
    return out.getvalue().encode("utf-8-sig")


def pdf_report(data):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="SmallText",
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            spaceAfter=5,
            wordWrap="CJK",
        )
    )
    styles["Title"].textColor = colors.HexColor("#102c45")
    styles["Heading2"].textColor = colors.HexColor("#087f83")

    def p(text, style="SmallText"):
        # XML is escaped; advisory content cannot inject ReportLab markup or file/network links.
        clean = (
            str(text if text is not None else "Not supplied")
            .encode("latin-1", "replace")
            .decode("latin-1")
        )
        return Paragraph(escape(clean), styles[style])

    story = [
        p("VULNWATCH AI", "Title"),
        p("Vulnerability Intelligence Report", "Heading2"),
        p("Generated (UTC): " + str(data["generated_at"])),
        p("Stored evidence only. Deterministic analysis. No LLM generation."),
        Spacer(1, 12),
    ]

    def table(headers, rows, widths):
        value = Table(
            [[p(cell) for cell in headers]]
            + [[p(cell) for cell in row] for row in rows],
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT",
        )
        value.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6f3f3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor("#087f83")),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        return value

    story += [
        table(
            ["Stored CVEs", "Known exploited (stored)", "Unread local alerts"],
            [
                [
                    data["total_vulnerabilities"],
                    data["known_exploited_stored"],
                    data["unread_alerts"],
                ]
            ],
            [170, 170, 170],
        ),
        p("Severity distribution", "Heading2"),
        table(
            ["Published severity", "Stored count"],
            list(data["severity_distribution"].items()) or [["No data", 0]],
            [340, 170],
        ),
        p("Data freshness", "Heading2"),
    ]
    story.extend(
        p(
            f"{item['source']}: last successful sync {item['last_success_at']}; watermark {item['watermark']}"
        )
        for item in data["freshness"]
    )
    if not data["freshness"]:
        story.append(p("No successful source synchronization recorded."))
    story += [
        p("Evidence and coverage limitations", "Heading2"),
        *[p(note) for note in data["limitations"]],
        p(
            f"Detail rows included: {len(data['vulnerabilities'])}; truncated: {data['details_truncated']}"
        ),
        p("Monitored software", "Heading2"),
        table(
            ["Name", "Declared vendor/product", "Installed version"],
            [
                [
                    x["name"],
                    f"{x['vendor'] or 'Unknown'} / {x['product'] or 'Unknown'}",
                    x["installed_version"],
                ]
                for x in data["software"]
            ]
            or [["No monitored software", "Unknown", "Unknown"]],
            [170, 230, 110],
        ),
        p("Relevant vulnerability matches", "Heading2"),
        table(
            ["CVE", "Match status", "Evidence / software ID"],
            [
                [
                    x["cve_id"],
                    x["status"],
                    x["reason"] + " Software: " + x["software_id"],
                ]
                for x in data["matches"]
            ]
            or [["No matches", "Not assessed", "No match is not evidence of safety."]],
            [110, 80, 320],
        ),
        PageBreak(),
        p("Prioritized vulnerability evidence", "Heading2"),
    ]
    if not data["vulnerabilities"]:
        story.append(p("No stored vulnerability records available."))
    for row in data["vulnerabilities"]:
        risk = row["risk"]
        rem = row["remediation"]
        story.extend(
            [
                KeepTogether(
                    [
                        p(row["cve_id"], "Heading3"),
                        p(
                            f"Custom priority: {risk['priority']} | Severity: {risk['published_severity'] or 'Unknown'} | CVSS: {risk['cvss_score'] if risk['cvss_score'] is not None else 'Not supplied'}"
                        ),
                        p(risk["known_exploitation"]),
                    ]
                ),
                p(row["description"]),
                p("Risk explanation: " + " ".join(risk["explanation"])),
                p(
                    "Remediation: "
                    + (
                        rem["guidance"]
                        or "No verified remediation guidance in stored evidence."
                    )
                ),
                *[p("Source: " + ref["url"]) for ref in row["references"]],
                Spacer(1, 10),
            ]
        )

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#526577"))
        canvas.drawString(
            42, 25, "VulnWatch AI | Local evidence subset | Exposure unknown"
        )
        canvas.drawRightString(A4[0] - 42, 25, f"Page {doc.page}")

    SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=42,
        leftMargin=42,
        topMargin=38,
        bottomMargin=44,
        title="VulnWatch AI - Vulnerability Intelligence Report",
    ).build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
