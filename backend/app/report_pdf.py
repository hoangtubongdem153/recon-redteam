"""Render the scan report data as a readable, self-contained PDF."""

import io
import json
import os
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle


def _font_name() -> str:
    candidates = [
        os.getenv("REPORT_FONT_PATH", ""),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "C:/Windows/Fonts/arial.ttf",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            if "ReconReport" not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont("ReconReport", candidate))
            return "ReconReport"
    raise RuntimeError("A Unicode TrueType report font is required")


def render_report_pdf(report: dict) -> bytes:
    font = _font_name()
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("ReportNormal", parent=styles["Normal"], fontName=font,
                            fontSize=8.5, leading=13, spaceAfter=5, splitLongWords=1)
    title = ParagraphStyle("ReportTitle", parent=normal, fontSize=17, leading=23,
                           textColor=colors.HexColor("#17303c"), spaceAfter=14)
    heading = ParagraphStyle("ReportHeading", parent=normal, fontSize=12, leading=17,
                             textColor=colors.HexColor("#17303c"), spaceBefore=14, spaceAfter=8)
    subheading = ParagraphStyle("ReportSubheading", parent=normal, fontSize=10, leading=14,
                                textColor=colors.HexColor("#315160"), spaceBefore=10, spaceAfter=5)
    cell = ParagraphStyle("ReportCell", parent=normal, fontSize=7.3, leading=10, spaceAfter=0)
    output = io.BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, leftMargin=38, rightMargin=38,
                                 topMargin=42, bottomMargin=42, title=f"Báo cáo recon: {report['project']['name']}")
    width = A4[0] - 76
    story = []

    def p(value: object, style=normal):
        return Paragraph(escape(str(value if value is not None else "—")).replace("\n", "<br/>"), style)

    def table(headers: list[str], rows: list[list[object]], widths: list[float]):
        data = [[p(value, cell) for value in headers]]
        data.extend([[p(value, cell) for value in row] for row in rows])
        result = LongTable(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce8ec")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7f8")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW", (0, 0), (-1, 0), .5, colors.HexColor("#abc0c8")),
        ]))
        story.extend([result, Spacer(1, 8)])

    project, scan = report["project"], report["scan"]
    story.extend([p(f"Báo cáo recon: {project['name']}", title),
                  p(f"Domain gốc: {project['root_domain']}"),
                  p(f"Scan: {scan['id']} ({scan['profile']}, {scan['state']})"),
                  p(f"Bắt đầu: {scan['started_at']}"),
                  p("Độ phủ pipeline", heading)])
    coverage = scan.get("coverage") or {}
    table(["Bước", "Trạng thái", "Số mục", "Chi tiết"],
          [[name, value.get("status", ""), value.get("count", 0), value.get("detail", "")]
           for name, value in coverage.items()], [width * .19, width * .18, width * .10, width * .53])
    gaps = [(name, value) for name, value in coverage.items()
            if value.get("status") in ("failed", "partial")
            or (scan["profile"] == "deep" and name in ("naabu", "nmap", "nuclei")
                and value.get("status") == "skipped")]
    if gaps:
        story.append(p(f"Độ phủ chưa đầy đủ: {len(gaps)} bước cần kiểm tra.", subheading))
        for name, value in gaps:
            story.append(p(f"{name} ({value['status']}): {value.get('detail') or 'Xem artifact và policy dự án.'}"))

    story.append(p("Tổng số observation", heading))
    table(["Loại", "Số lượng"], [[kind, count] for kind, count in sorted(report["counts"].items())],
          [width * .72, width * .28])
    story.append(p("Tài sản và endpoint", heading))
    for kind, items in report["asset_samples"].items():
        story.append(p(f"{kind} ({report['counts'][kind]})", subheading))
        rows = [[item["asset"], item["source"], json.dumps(item["data"], ensure_ascii=False, default=str)[:180]]
                for item in items]
        table(["Tài sản", "Nguồn", "Chi tiết"], rows, [width * .39, width * .15, width * .46])
        remaining = report["counts"][kind] - len(items)
        if remaining > 0:
            story.append(p(f"Còn {remaining} bản ghi; xem toàn bộ trong dashboard hoặc xuất JSONL/CSV."))

    changes = report["changes"]
    story.extend([p("Thay đổi so với lần quét trước", heading),
                  p(f"Bản ghi mới: {len(changes['added'])}"),
                  p(f"Không thấy lại trong các bước so sánh được: {len(changes['removed'])}"),
                  p("Finding cần xác minh", heading)])
    if report["findings"]:
        for item in report["findings"]:
            evidence = item.get("evidence") or {}
            story.extend([p(item["title"], subheading), p(f"Asset: {item['asset']}"),
                          p(f"Severity: {item['severity']} | Confidence: {item['confidence']} | Source: {item['source']}"),
                          p(item["description"])])
            if item["source"] == "nuclei":
                story.extend([p(f"Template ID: {evidence.get('template_id', '—')}"),
                              p(f"Matcher: {evidence.get('matcher_name', '—')}"),
                              p(f"Evidence: {evidence.get('evidence_summary', '—')}"),
                              p(f"Raw artifact: {evidence.get('artifact', 'nuclei.jsonl')}")])
    else:
        story.append(p("Chưa có finding được ghi nhận; điều này không chứng minh mục tiêu không có lỗ hổng."))
    story.append(p("Giới hạn", heading))
    story.extend(p(f"• {item}") for item in report["limitations"])

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(font, 8)
        canvas.setFillColor(colors.HexColor("#617985"))
        canvas.drawString(38, 25, project["name"][:45])
        canvas.drawRightString(A4[0] - 38, 25, f"Trang {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
