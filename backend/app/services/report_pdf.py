"""Builds the downloadable PDF audit report."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from ..models import ScanReport, Vulnerability

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#b91c1c"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#ca8a04"),
    "Low": colors.HexColor("#2563eb"),
}


def build_pdf(report: ScanReport, vulns: list[Vulnerability], counts: dict[str, int]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title=f"Audit report #{report.report_id}",
    )
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=9, leading=12)
    code = ParagraphStyle("code", parent=styles["Code"], fontSize=7.5, leading=9.5,
                          backColor=colors.HexColor("#f3f4f6"), borderPadding=4)
    sub = report.submission
    story = [
        Paragraph("AI Code Reviewer &amp; Security Auditor", styles["Title"]),
        Paragraph(f"Audit report #{report.report_id}", styles["Heading2"]),
        Paragraph(
            f"<b>Project:</b> {escape(sub.project.project_name)} &nbsp; "
            f"<b>Upload:</b> {escape(sub.file_name)} ({sub.file_count} file(s)) &nbsp; "
            f"<b>Date:</b> {report.generated_on:%d %b %Y %H:%M} UTC",
            small,
        ),
        Paragraph(
            f"<b>Total issues:</b> {report.total_issues} &nbsp; <b>Risk score:</b> {report.risk_score}/100 &nbsp; "
            f"<b>AI review:</b> {'yes' if report.ai_used else 'not available (rule-based advice shown)'}",
            small,
        ),
        Spacer(1, 6),
    ]

    summary = Table(
        [list(counts.keys()), [str(v) for v in counts.values()]],
        colWidths=[40 * mm] * len(counts),
    )
    summary.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        *[("BACKGROUND", (i, 0), (i, 0), SEVERITY_COLORS.get(s, colors.grey)) for i, s in enumerate(counts)],
        ("FONTSIZE", (0, 1), (-1, 1), 14),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.grey),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story += [summary, Spacer(1, 10)]

    if not vulns:
        story.append(Paragraph("No issues were found.", styles["BodyText"]))

    for i, v in enumerate(vulns, start=1):
        color = SEVERITY_COLORS.get(v.severity, colors.grey).hexval()[2:]
        block = [
            Paragraph(
                f'{i}. <font color="#{color}"><b>[{v.severity}]</b></font> <b>{escape(v.type)}</b>'
                f" &nbsp;<font size=8>({v.category}{', ' + v.cwe if v.cwe else ''})</font>",
                styles["Heading4"],
            ),
            Paragraph(f"<b>Location:</b> {escape(v.file_name)}, line {v.line_no} &nbsp; "
                      f"<b>Found by:</b> {v.detected_by}", small),
            Paragraph(escape(v.description), small),
        ]
        if v.code_snippet:
            block.append(Preformatted(_number(v.code_snippet, v.snippet_start), code, maxLineLength=110))
        if v.suggestion:
            label = "AI explanation" if v.suggestion.source == "ai" else "Recommendation"
            block.append(Paragraph(f"<b>{label}:</b> {escape(v.suggestion.explanation)}", small))
            if v.suggestion.fixed_code:
                block.append(Paragraph("<b>Suggested fix:</b>", small))
                block.append(Preformatted(v.suggestion.fixed_code, code, maxLineLength=110))
        block.append(Spacer(1, 8))
        story.append(KeepTogether(block))

    doc.build(story)
    return buf.getvalue()


def _number(snippet: str, start: int) -> str:
    return "\n".join(f"{n:>4} | {line}" for n, line in enumerate(snippet.splitlines(), start=start))
