from pathlib import Path
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib.units import mm

from core.config import REPORTS_DIR, APP_NAME


def generate_scan_report(scan_result, scan_type="URL", virustotal=None):

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"SentinelX_{scan_type}_{timestamp}.pdf"
    output_path = REPORTS_DIR / filename

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=21,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#123B70"),
        spaceAfter=10
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#123B70"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    story = []

    story.append(Paragraph(APP_NAME, title_style))
    story.append(
        Paragraph("CYBERSECURITY SCAN REPORT", styles["Heading2"])
    )
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            f"Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            normal_style
        )
    )

    story.append(
        Paragraph(f"Scan type: {scan_type}", normal_style)
    )

    story.append(Spacer(1, 12))

    story.append(
        Paragraph("1. Scan Summary", heading_style)
    )

    summary_data = [
        ["Field", "Result"],
        ["Target", str(
            scan_result.get("target")
            or scan_result.get("file_name")
            or scan_result.get("sender")
            or "N/A"
        )],
        ["Risk Level", str(scan_result.get("risk_level", "N/A"))],
        ["Risk Score", f"{scan_result.get('risk_score', 'N/A')}/100"]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[45 * mm, 115 * mm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(summary_table)

    story.append(
        Paragraph("2. Security Findings", heading_style)
    )

    findings = scan_result.get("findings", [])

    if findings:
        for finding in findings:
            story.append(
                Paragraph(
                    f"- {finding}",
                    normal_style
                )
            )
            story.append(Spacer(1, 4))
    else:
        story.append(
            Paragraph("No findings were recorded.", normal_style)
        )

    story.append(
        Paragraph("3. Technical Details", heading_style)
    )

    excluded = {"findings", "urls"}

    for key, value in scan_result.items():

        if key in excluded:
            continue

        story.append(
            Paragraph(
                f"<b>{key.replace('_', ' ').title()}:</b> {value}",
                normal_style
            )
        )
        story.append(Spacer(1, 4))

    if scan_result.get("urls"):

        story.append(
            Paragraph("Detected URLs", heading_style)
        )

        for url in scan_result["urls"]:
            story.append(Paragraph(str(url), normal_style))

    if virustotal:

        story.append(
            Paragraph("4. VirusTotal Threat Intelligence", heading_style)
        )

        if virustotal.get("available"):

            stats = virustotal.get("stats") or {}

            vt_data = [
                ["Category", "Detections"],
                ["Malicious", str(stats.get("malicious", 0))],
                ["Suspicious", str(stats.get("suspicious", 0))],
                ["Harmless", str(stats.get("harmless", 0))],
                ["Undetected", str(stats.get("undetected", 0))]
            ]

            vt_table = Table(vt_data, colWidths=[80 * mm, 80 * mm])

            vt_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B70")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 7)
            ]))

            story.append(vt_table)

            if virustotal.get("report_url"):
                story.append(Spacer(1, 8))
                story.append(
                    Paragraph(
                        f"VirusTotal Report: {virustotal['report_url']}",
                        normal_style
                    )
                )

        else:

            story.append(
                Paragraph(
                    virustotal.get(
                        "message",
                        "No existing VirusTotal report found."
                    ),
                    normal_style
                )
            )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "Disclaimer: This report contains automated security analysis. "
            "A low risk score does not guarantee that a target is safe.",
            styles["Italic"]
        )
    )

    document.build(story)

    return output_path