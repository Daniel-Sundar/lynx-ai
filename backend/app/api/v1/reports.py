"""Reports generation, listing, and secure file download endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.ai.model_manager import get_model_manager
from app.core.deps import record_audit_log, require_roles
from app.database.session import get_db
from app.models.entities import Analysis, Incident, Report, User
from app.schemas import ReportGenerateRequest
from app.services.reports import generate_report_file

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("")
def list_reports(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rows = db.query(Report).order_by(Report.created_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "id": r.id,
                "title": r.title,
                "report_type": r.report_type,
                "format": r.format,
                "file_size_bytes": r.file_size_bytes,
                "incident_id": r.incident_id,
                "analysis_id": r.analysis_id,
                "summary": r.summary,
                "is_synthetic_included": r.is_synthetic_included,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    aq = db.query(Analysis)
    iq = db.query(Incident)
    if not payload.include_synthetic:
        aq = aq.filter(Analysis.is_synthetic.is_(False))
        iq = iq.filter(Incident.is_synthetic.is_(False))

    analyses_rows = []
    incidents_rows = []

    if payload.analysis_id:
        a = db.query(Analysis).filter(Analysis.id == payload.analysis_id).first()
        if not a:
            raise HTTPException(status_code=404, detail="Analysis not found.")
        analyses_rows = [a]
    else:
        analyses_rows = aq.order_by(Analysis.created_at.desc()).limit(25).all()

    if payload.incident_id:
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found.")
        incidents_rows = [inc]
    else:
        incidents_rows = iq.order_by(Incident.updated_at.desc()).limit(15).all()

    synth_included = any(a.is_synthetic for a in analyses_rows) or any(i.is_synthetic for i in incidents_rows)
    title = (payload.title or f"LYNX AI {payload.report_type.replace('_', ' ').title()} Report").strip()

    health = get_model_manager().get_health()
    models_info = [
        {"name": k, "display_name": v["display_name"], "status": v["status"], "version": v["version"]}
        for k, v in health["models"].items()
    ]

    summary_text = (
        f"This {payload.report_type} report summarizes {len(analyses_rows)} stored threat analysis "
        f"record(s) and {len(incidents_rows)} incident record(s) from the LYNX AI platform."
    )
    if synth_included:
        summary_text += " Note: Clearly labeled synthetic demonstration data is included."

    recommendations: list[str] = []
    for a in analyses_rows[:6]:
        for r in (a.recommendations or [])[:2]:
            if r not in recommendations:
                recommendations.append(r)
    if not recommendations:
        recommendations = [
            "Validate flagged indicators against authorized internal telemetry before containment.",
            "Maintain MFA enforcement and review high-risk incidents with assigned analysts.",
        ]

    report_payload = {
        "executive_summary": summary_text,
        "is_synthetic_included": synth_included,
        "summary_stats": {
            "Total Analyses Included": len(analyses_rows),
            "Critical Analyses": sum(1 for a in analyses_rows if a.severity == "critical"),
            "High Severity Analyses": sum(1 for a in analyses_rows if a.severity == "high"),
            "Incidents Included": len(incidents_rows),
            "Open Incidents": sum(1 for i in incidents_rows if i.status in ("New", "Investigating")),
            "AI Models Loaded": f"{health['loaded_count']} / {health['total_models']}",
        },
        "analyses": [
            {
                "id": a.id,
                "analysis_type": a.analysis_type,
                "input_summary": a.input_summary,
                "classification": a.classification,
                "risk_score": a.risk_score,
                "severity": a.severity,
                "model_name": a.model_name,
                "model_version": a.model_version,
                "is_synthetic": a.is_synthetic,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in analyses_rows
        ],
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "status": i.status,
                "severity": i.severity,
                "category": i.category,
                "description": i.description,
                "resolution_notes": i.resolution_notes,
                "is_synthetic": i.is_synthetic,
                "updated_at": i.updated_at.isoformat() if i.updated_at else None,
            }
            for i in incidents_rows
        ],
        "recommendations": recommendations,
        "models": models_info,
    }

    out_path, size_bytes = generate_report_file(
        report_title=title,
        report_type=payload.report_type,
        fmt=payload.format,
        payload=report_payload,
    )

    row = Report(
        title=title,
        report_type=payload.report_type,
        format=payload.format,
        file_path=str(out_path),
        file_size_bytes=size_bytes,
        incident_id=payload.incident_id,
        analysis_id=payload.analysis_id,
        generated_by_user_id=current_user.id,
        summary=summary_text,
        is_synthetic_included=synth_included,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    record_audit_log(
        db, "report.generate", user=current_user, resource_type="report", resource_id=row.id,
        request=request, details={"format": row.format, "type": row.report_type},
    )
    return {
        "id": row.id,
        "title": row.title,
        "report_type": row.report_type,
        "format": row.format,
        "file_size_bytes": row.file_size_bytes,
        "summary": row.summary,
        "is_synthetic_included": row.is_synthetic_included,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.query(Report).filter(Report.id == report_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = Path(row.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Generated report file is missing from disk.")
    media = "application/pdf" if row.format == "pdf" else "application/json"
    return FileResponse(path, media_type=media, filename=path.name)
