import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_advisory_pdf(advisory: Dict[str, Any], live_iocs: List[Dict[str, Any]]) -> bytes:
    """Generate a formal PKCERT / CISA-grade Threat Intelligence Advisory PDF."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=advisory.get("advisory_id", "PakIntel-CTI Advisory"),
    )
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0F172A")
    slate = colors.HexColor("#334155")
    accent = colors.HexColor("#0F766E")
    crimson = colors.HexColor("#B91C1C")
    amber = colors.HexColor("#B45309")
    border = colors.HexColor("#CBD5E1")
    bg_light = colors.HexColor("#F8FAFC")

    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, leading=20, textColor=navy, spaceAfter=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11.5, leading=15, textColor=accent, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9.5, leading=14, textColor=slate, spaceAfter=6)
    mono = ParagraphStyle("Mono", parent=styles["Code"], fontSize=8, leading=10, textColor=navy)

    story = []

    # Top Formal Banner
    tlp = advisory.get("tlp", "TLP:AMBER")
    sev = advisory.get("severity", "HIGH")
    sev_color = crimson if sev == "CRITICAL" else amber if sev == "HIGH" else accent
    banner = Table(
        [[
            Paragraph(f"<font color='white'><b>PAKINTEL-CTI · FORMAL THREAT ADVISORY</b></font>", body),
            Paragraph(f"<font color='white'><b>{advisory.get('advisory_id', 'ADV-2026')} | {tlp} | {sev}</b></font>", body),
        ]],
        colWidths=[95 * mm, 79 * mm],
    )
    banner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), navy),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ])
    )
    story.append(banner)
    story.append(Spacer(1, 8))

    story.append(Paragraph(advisory.get("title", "Cyber Threat Advisory"), h1))

    # Metadata Grid
    meta_rows = [
        ["Sector", advisory.get("sector", "All Sectors"), "Scope", str(advisory.get("scope", "pakistan")).upper()],
        ["Attributed Actor", advisory.get("apt_group", "Under Investigation"), "Published (UTC)", advisory.get("created_at", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"))],
    ]
    meta_tbl = Table(meta_rows, colWidths=[32 * mm, 55 * mm, 32 * mm, 55 * mm])
    meta_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), bg_light),
            ("BACKGROUND", (2, 0), (2, -1), bg_light),
            ("GRID", (0, 0), (-1, -1), 0.5, border),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 6))

    # Executive Summary & Technical Analysis
    story.append(Paragraph("1. Executive Summary", h2))
    story.append(Paragraph(advisory.get("executive_summary", ""), body))

    story.append(Paragraph("2. Technical Analysis & Adversary TTPs", h2))
    story.append(Paragraph(advisory.get("technical_analysis", ""), body))

    # MITRE ATT&CK Table
    mitre_raw = advisory.get("mitre_json", "[]")
    mitre_list = json.loads(mitre_raw) if isinstance(mitre_raw, str) else mitre_raw
    if mitre_list:
        story.append(Paragraph("3. MITRE ATT&CK Mapping", h2))
        m_rows = [["Technique ID", "Technique Name", "Tactic"]]
        for m in mitre_list[:15]:
            m_rows.append([m.get("id", ""), m.get("name", ""), m.get("tactic", "")])
        m_tbl = Table(m_rows, colWidths=[32 * mm, 92 * mm, 50 * mm])
        m_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_light]),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(m_tbl)

    # Mitigations
    mits_raw = advisory.get("mitigations_json", "[]")
    mits = json.loads(mits_raw) if isinstance(mits_raw, str) else mits_raw
    if mits:
        story.append(Paragraph("4. Recommended Defenses & Mitigations", h2))
        for idx, m in enumerate(mits, 1):
            story.append(Paragraph(f"<b>{idx}.</b> {m}", body))

    # Live Verified IOC Appendix
    if live_iocs:
        story.append(Paragraph(f"5. Verified Indicators of Compromise ({len(live_iocs)} High-Confidence Sample)", h2))
        i_rows = [["Indicator (Defanged)", "Type", "Malware / Threat", "Conf.", "Source"]]
        for r in live_iocs[:25]:
            defanged = str(r.get("ioc_value", "")).replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")[:64]
            i_rows.append([
                Paragraph(defanged, mono),
                str(r.get("ioc_type", "")),
                str(r.get("malware_family") or r.get("threat_type") or "")[:24],
                f"{r.get('confidence', 0)}%",
                str(r.get("source", ""))[:22],
            ])
        i_tbl = Table(i_rows, colWidths=[72 * mm, 18 * mm, 36 * mm, 14 * mm, 34 * mm])
        i_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), accent),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_light]),
                ("PADDING", (0, 0), (-1, -1), 4),
            ])
        )
        story.append(i_tbl)

    doc.build(story)
    return buf.getvalue()
