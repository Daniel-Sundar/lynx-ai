"""Structured JSON and PDF report generator using ReportLab."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.config import get_settings


def _sanitize_text(val: Any, max_len: int = 1200) -> str:
    txt = str(val if val is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return txt[:max_len]


def generate_report_file(
    report_title: str,
    report_type: str,
    fmt: str,
    payload: dict[str, Any],
) -> tuple[Path, int]:
    settings = get_settings()
    out_dir = Path(settings.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    file_id = uuid.uuid4().hex[:12]

    if fmt == "json":
        out_path = out_dir / f"lynx_report_{report_type}_{file_id}.json"
        doc = {
            "platform": "LYNX AI — Intelligent Cyber Threat Detection & Autonomous Defense Platform",
            "title": report_title,
            "report_type": report_type,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
        out_path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        return out_path, out_path.stat().st_size

    out_path = out_dir / f"lynx_report_{report_type}_{file_id}.pdf"
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=report_title,
        author="LYNX AI",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LynxTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#080B14"),
        spaceAfter=4,
    )
    brand_style = ParagraphStyle(
        "LynxBrand",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#0891B2"),
        fontName="Helvetica-Bold",
        spaceAfter=2,
    )
    h2_style = ParagraphStyle(
        "LynxH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "LynxBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#334155"),
    )

    story: list[Any] = [
        Paragraph("LYNX AI  |  DETECT. UNDERSTAND. PREDICT. DEFEND.", brand_style),
        Paragraph(_sanitize_text(report_title, 180), title_style),
        Paragraph(
            f"Report Type: <b>{_sanitize_text(report_type.upper())}</b> &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"Generated: {_sanitize_text(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))}",
            body_style,
        ),
        Spacer(1, 6),
        HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#22D3EE")),
        Spacer(1, 10),
    ]

    if payload.get("is_synthetic_included"):
        story.append(
            Paragraph(
                "<b>DATA NOTICE:</b> This report includes records labeled as <i>SYNTHETIC DEMO</i>. "
                "Synthetic records are provided for demonstration and do not represent real-world incidents.",
                ParagraphStyle("SynthWarn", parent=body_style, backColor=colors.HexColor("#FEF3C7"), borderPadding=6),
            )
        )
        story.append(Spacer(1, 8))

    story.append(Paragraph("Executive Summary", h2_style))
    story.append(Paragraph(_sanitize_text(payload.get("executive_summary", ""), 2000), body_style))

    # Summary KPIs table if present
    summary_stats = payload.get("summary_stats") or {}
    if summary_stats:
        story.append(Paragraph("Key Metrics", h2_style))
        rows = [["Metric", "Value"]]
        for k, v in summary_stats.items():
            rows.append([_sanitize_text(k), _sanitize_text(v)])
        tbl = Table(rows, colWidths=[3.4 * inch, 3.6 * inch])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D1220")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F8FAFC"), colors.HexColor("#EFF6FF")]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(tbl)

    # Analyses section
    analyses = payload.get("analyses") or []
    if analyses:
        story.append(Paragraph("Analysis Findings &amp; Evidence", h2_style))
        rows = [["Type", "Summary", "Classification", "Risk", "Severity", "Model"]]
        for a in analyses[:15]:
            tag = " [DEMO]" if a.get("is_synthetic") else ""
            rows.append([
                _sanitize_text(a.get("analysis_type", ""), 20),
                _sanitize_text((a.get("input_summary", "") + tag)[:58], 80),
                _sanitize_text(a.get("classification", ""), 24),
                _sanitize_text(a.get("risk_score", "n/a"), 12),
                _sanitize_text(str(a.get("severity", "")).upper(), 12),
                _sanitize_text(a.get("model_name", ""), 24),
            ])
        tbl = Table(rows, colWidths=[0.65 * inch, 2.35 * inch, 1.05 * inch, 0.55 * inch, 0.75 * inch, 1.65 * inch])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D1220")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(tbl)

    # Incidents section
    incidents = payload.get("incidents") or []
    if incidents:
        story.append(Paragraph("Incident Details &amp; Timeline", h2_style))
        for inc in incidents[:10]:
            story.append(
                Paragraph(
                    f"<b>{_sanitize_text(inc.get('title', ''), 150)}</b> "
                    f"[{_sanitize_text(inc.get('status', ''))} | {_sanitize_text(str(inc.get('severity', '')).upper())}]",
                    body_style,
                )
            )
            if inc.get("description"):
                story.append(Paragraph(_sanitize_text(inc["description"], 600), body_style))
            if inc.get("resolution_notes"):
                story.append(Paragraph(f"<i>Resolution:</i> {_sanitize_text(inc['resolution_notes'], 500)}", body_style))
            story.append(Spacer(1, 5))

    # Defensive recommendations
    recs = payload.get("recommendations") or []
    if recs:
        story.append(Paragraph("Defensive Recommendations", h2_style))
        for i, r in enumerate(recs[:10], start=1):
            story.append(Paragraph(f"{i}. {_sanitize_text(r, 300)}", body_style))

    # Model metadata
    models_info = payload.get("models") or []
    if models_info:
        story.append(Paragraph("AI Model Status &amp; Versions", h2_style))
        for m in models_info:
            story.append(
                Paragraph(
                    f"- <b>{_sanitize_text(m.get('display_name', m.get('name')))}</b>: "
                    f"status=<code>{_sanitize_text(m.get('status'))}</code>, "
                    f"version=<code>{_sanitize_text(m.get('version'))}</code>",
                    body_style,
                )
            )

    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#94A3B8")))
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            "Generated by LYNX AI. No API keys, passwords, or secrets are included. "
            "Model probabilities and anomaly scores are decision-support aids and do not replace human verification.",
            ParagraphStyle("Footer", parent=body_style, fontSize=8, textColor=colors.HexColor("#64748B")),
        )
    )

    doc.build(story)
    return out_path, out_path.stat().st_size
