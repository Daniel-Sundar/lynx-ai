"""Dashboard overview, activity timeline, and threat distribution endpoints."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.ai.model_manager import get_model_manager
from app.core.deps import get_current_user
from app.database.session import get_db
from app.models.entities import Analysis, AnomalyResult, DefenseAction, Incident, User
from app.services.defense import get_policy, is_staff
from app.services.scanner import visible_analyses, visible_incidents

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
def dashboard_overview(
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    aq = visible_analyses(db, current_user)
    iq = visible_incidents(db, current_user)
    anq = db.query(AnomalyResult)
    if not is_staff(current_user):
        anq = anq.filter(AnomalyResult.is_synthetic.is_(True))
    if not include_synthetic:
        aq = aq.filter(Analysis.is_synthetic.is_(False))
        iq = iq.filter(Incident.is_synthetic.is_(False))
        anq = anq.filter(AnomalyResult.is_synthetic.is_(False))

    analyses = aq.order_by(Analysis.created_at.desc()).all()
    incidents = iq.order_by(Incident.updated_at.desc()).all()
    anomalies = anq.filter(AnomalyResult.is_anomaly.is_(True)).all()

    threats_detected = sum(
        1 for a in analyses if a.severity in ("high", "critical") or a.classification in ("phishing", "anomalous", "malicious_high_risk", "suspicious")
    )
    critical_alerts = sum(1 for a in analyses if a.severity == "critical")
    phishing_detections = sum(1 for a in analyses if a.analysis_type == "email" and a.classification == "phishing")
    suspicious_urls = sum(1 for a in analyses if a.analysis_type == "url" and a.classification in ("phishing", "suspicious"))
    open_incidents = sum(1 for i in incidents if i.status in ("New", "Investigating"))
    synthetic_count = sum(1 for a in analyses if a.is_synthetic)

    avg_risk = round(sum(a.risk_score for a in analyses) / len(analyses), 1) if analyses else 0.0
    mgr = get_model_manager()
    model_health = mgr.get_health()

    recent_events = [
        {
            "id": a.id,
            "analysis_type": a.analysis_type,
            "input_summary": a.input_summary,
            "classification": a.classification,
            "risk_score": a.risk_score,
            "severity": a.severity,
            "model_name": a.model_name,
            "model_status": a.model_status,
            "is_synthetic": a.is_synthetic,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in analyses[:10]
    ]

    recent_investigations = [
        {
            "id": i.id,
            "title": i.title,
            "status": i.status,
            "severity": i.severity,
            "category": i.category,
            "is_synthetic": i.is_synthetic,
            "updated_at": i.updated_at.isoformat() if i.updated_at else None,
        }
        for i in incidents[:6]
    ]

    return {
        "kpis": {
            "total_analyses": len(analyses),
            "threats_detected": threats_detected,
            "critical_alerts": critical_alerts,
            "phishing_detections": phishing_detections,
            "suspicious_urls": suspicious_urls,
            "behavioral_anomalies": len(anomalies),
            "open_incidents": open_incidents,
            "average_risk_score": avg_risk,
            "synthetic_analyses": synthetic_count,
        },
        "contains_synthetic_data": synthetic_count > 0,
        "recent_events": recent_events,
        "recent_investigations": recent_investigations,
        "model_health": model_health,
        "defense": {
            "mode": get_policy(db)["mode"],
            "active_blocks": db.query(DefenseAction).filter(DefenseAction.status == "active").count(),
            "waiting_for_review": db.query(DefenseAction).filter(DefenseAction.status == "proposed").count(),
        },
    }


@router.get("/activity")
def dashboard_activity(
    days: int = Query(default=10, ge=3, le=60),
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days - 1)
    q = visible_analyses(db, current_user).filter(Analysis.created_at >= cutoff.replace(hour=0, minute=0, second=0, microsecond=0))
    if not include_synthetic:
        q = q.filter(Analysis.is_synthetic.is_(False))
    rows = q.all()

    buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "threats": 0, "critical": 0, "benign": 0}
    )
    for offset in range(days):
        day_key = (cutoff + timedelta(days=offset)).strftime("%Y-%m-%d")
        _ = buckets[day_key]

    for a in rows:
        if not a.created_at:
            continue
        day_key = a.created_at.strftime("%Y-%m-%d")
        if day_key not in buckets:
            continue
        buckets[day_key]["total"] += 1
        if a.severity in ("high", "critical"):
            buckets[day_key]["threats"] += 1
        if a.severity == "critical":
            buckets[day_key]["critical"] += 1
        if a.severity == "low":
            buckets[day_key]["benign"] += 1

    series = [
        {"date": k, "label": k[5:], **v}
        for k, v in sorted(buckets.items())
    ]
    return {"days": days, "series": series, "include_synthetic": include_synthetic}


@router.get("/threat-distribution")
def dashboard_distribution(
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = visible_analyses(db, current_user)
    if not include_synthetic:
        q = q.filter(Analysis.is_synthetic.is_(False))
    rows = q.all()

    by_type = Counter(a.analysis_type for a in rows)
    by_severity = Counter(a.severity for a in rows)
    by_class = Counter(a.classification for a in rows)

    return {
        "by_category": [
            {"name": k.upper(), "key": k, "count": v}
            for k, v in by_type.most_common()
        ],
        "by_severity": [
            {"name": k.capitalize(), "key": k, "count": by_severity.get(k, 0)}
            for k in ("critical", "high", "moderate", "low")
        ],
        "by_classification": [
            {"name": k.replace("_", " ").title(), "key": k, "count": v}
            for k, v in by_class.most_common()
        ],
        "include_synthetic": include_synthetic,
    }
