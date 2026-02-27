from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from datetime import datetime

from core.diff_engine import compare_scans
from core.database import get_scan_vulnerabilities


def generate_pdf_report(old_scan_id, new_scan_id, output_file="SentinelHunter_Report.pdf"):

    diff = compare_scans(old_scan_id, new_scan_id)
    old_vulns = get_scan_vulnerabilities(old_scan_id)
    new_vulns = get_scan_vulnerabilities(new_scan_id)

    doc = SimpleDocTemplate(output_file, pagesize=A4)
    elements = []
    styles = getSampleStyleSheet()

    elements.append(Paragraph("SentinelHunter Enterprise Security Report", styles["Heading1"]))
    elements.append(Spacer(1, 0.3 * inch))

    elements.append(Paragraph(f"Generated: {datetime.utcnow()}", styles["Normal"]))
    elements.append(Paragraph(f"Old Scan ID: {old_scan_id}", styles["Normal"]))
    elements.append(Paragraph(f"New Scan ID: {new_scan_id}", styles["Normal"]))
    elements.append(Spacer(1, 0.5 * inch))

    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    elements.append(Spacer(1, 0.2 * inch))

    summary_data = [
        ["Metric", "Value"],
        ["Total Old Findings", str(len(old_vulns))],
        ["Total New Findings", str(len(new_vulns))],
        ["New Vulnerabilities", str(len(diff["new"]))],
        ["Resolved Vulnerabilities", str(len(diff["resolved"]))],
        ["Unchanged Vulnerabilities", str(len(diff["unchanged"]))],
    ]

    summary_table = Table(summary_data, colWidths=[3 * inch, 2 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.black),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 0.5 * inch))

    def build_section(title, data):
        elements.append(Paragraph(title, styles["Heading2"]))
        elements.append(Spacer(1, 0.2 * inch))

        if not data:
            elements.append(Paragraph("No findings.", styles["Normal"]))
            elements.append(Spacer(1, 0.3 * inch))
            return

        table_data = [["Type", "Severity", "Parameter", "Confidence", "Risk"]]

        for v in data:
            table_data.append([
                v["type"],
                v["severity"],
                v["parameter"],
                str(round(v["confidence"], 2)),
                str(round(v["risk_score"], 2))
            ])

        table = Table(table_data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkgrey),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ]))

        elements.append(table)
        elements.append(Spacer(1, 0.5 * inch))

    build_section("New Vulnerabilities", diff["new"])
    build_section("Resolved Vulnerabilities", diff["resolved"])
    build_section("Unchanged Vulnerabilities", diff["unchanged"])

    doc.build(elements)

    return output_file
