"""Behavioral Monitoring endpoints for authorized activity logs & anomaly triage."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.ai.model_manager import get_model_manager
from app.ai.risk_engine import compute_combined_risk
from app.core.deps import get_current_user, record_audit_log
from app.database.session import get_db
from app.models.entities import AnomalyResult, BehavioralEvent, User
from app.schemas import BehaviorEventInput

router = APIRouter(prefix="/behavior", tags=["Behavioral Monitoring"])


class AnomalyStatusUpdate(BaseModel):
    investigation_status: Literal["open", "reviewing", "benign_baseline", "escalated"]


@router.post("/events", status_code=status.HTTP_201_CREATED)
def ingest_behavior_event(
    payload: BehaviorEventInput,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    event_row = BehavioralEvent(
        actor_id=payload.actor_id,
        event_type=payload.event_type,
        resource=payload.resource,
        source_ip=payload.source_ip,
        failed_login_count=payload.failed_login_count,
        hour_of_day=payload.hour_of_day,
        session_duration_minutes=payload.session_duration_minutes,
        access_frequency_per_hour=payload.access_frequency_per_hour,
        unique_resources_accessed=payload.unique_resources_accessed,
        bytes_transferred_mb=payload.bytes_transferred_mb,
        is_synthetic=payload.is_synthetic,
    )
    if payload.event_timestamp:
        event_row.event_timestamp = payload.event_timestamp
    db.add(event_row)
    db.flush()

    mgr = get_model_manager()
    mgr.ensure_loaded()
    pred = mgr.anomaly_detector.predict(payload.model_dump())
    risk = compute_combined_risk(behavior_score=pred.get("anomaly_score"))
    score = risk["risk_score"] if risk["risk_score"] is not None else 0.0
    severity = risk["severity"] if risk["severity"] != "unknown" else "low"

    anom = AnomalyResult(
        event_id=event_row.id,
        is_anomaly=bool(pred["is_anomaly"]),
        anomaly_score=score,
        raw_decision_score=pred.get("raw_decision_score"),
        severity=severity,
        unusual_features=pred.get("unusual_features", []),
        investigation_status="open" if pred["is_anomaly"] else "benign_baseline",
        model_version=pred["model_version"],
        model_status=pred["model_status"],
        explanation=(
            "Statistical deviation from baseline behavior — NOT proof of an attack. "
            + risk["explanation"]
        ),
        recommended_actions=pred["recommendations"],
        is_synthetic=payload.is_synthetic,
    )
    db.add(anom)
    db.commit()
    db.refresh(event_row)
    db.refresh(anom)

    record_audit_log(
        db, "behavior.ingest_event", user=current_user, resource_type="behavioral_event",
        resource_id=event_row.id, request=request, details={"is_anomaly": anom.is_anomaly},
    )
    return {
        "event": {
            "id": event_row.id,
            "actor_id": event_row.actor_id,
            "event_type": event_row.event_type,
            "resource": event_row.resource,
            "source_ip": event_row.source_ip,
            "failed_login_count": event_row.failed_login_count,
            "hour_of_day": event_row.hour_of_day,
            "session_duration_minutes": event_row.session_duration_minutes,
            "access_frequency_per_hour": event_row.access_frequency_per_hour,
            "unique_resources_accessed": event_row.unique_resources_accessed,
            "bytes_transferred_mb": event_row.bytes_transferred_mb,
            "is_synthetic": event_row.is_synthetic,
            "event_timestamp": event_row.event_timestamp.isoformat(),
        },
        "anomaly": {
            "id": anom.id,
            "is_anomaly": anom.is_anomaly,
            "anomaly_score": anom.anomaly_score,
            "raw_decision_score": anom.raw_decision_score,
            "severity": anom.severity,
            "unusual_features": anom.unusual_features,
            "investigation_status": anom.investigation_status,
            "model_version": anom.model_version,
            "model_status": anom.model_status,
            "explanation": anom.explanation,
            "recommended_actions": anom.recommended_actions,
        },
    }


@router.get("/events")
def list_events(
    include_synthetic: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(BehavioralEvent)
    if not include_synthetic:
        q = q.filter(BehavioralEvent.is_synthetic.is_(False))
    rows = q.order_by(BehavioralEvent.event_timestamp.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": e.id,
                "actor_id": e.actor_id,
                "event_type": e.event_type,
                "resource": e.resource,
                "source_ip": e.source_ip,
                "failed_login_count": e.failed_login_count,
                "hour_of_day": e.hour_of_day,
                "session_duration_minutes": e.session_duration_minutes,
                "access_frequency_per_hour": e.access_frequency_per_hour,
                "unique_resources_accessed": e.unique_resources_accessed,
                "bytes_transferred_mb": e.bytes_transferred_mb,
                "is_synthetic": e.is_synthetic,
                "event_timestamp": e.event_timestamp.isoformat() if e.event_timestamp else None,
            }
            for e in rows
        ],
        "total": len(rows),
    }


@router.get("/anomalies")
def list_anomalies(
    only_anomalies: bool = Query(default=False),
    include_synthetic: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AnomalyResult)
    if only_anomalies:
        q = q.filter(AnomalyResult.is_anomaly.is_(True))
    if not include_synthetic:
        q = q.filter(AnomalyResult.is_synthetic.is_(False))
    rows = q.order_by(AnomalyResult.created_at.desc()).limit(limit).all()
    items = []
    for a in rows:
        ev = a.event
        items.append({
            "id": a.id,
            "event_id": a.event_id,
            "actor_id": ev.actor_id if ev else "unknown",
            "event_type": ev.event_type if ev else "unknown",
            "resource": ev.resource if ev else "",
            "source_ip": ev.source_ip if ev else None,
            "is_anomaly": a.is_anomaly,
            "anomaly_score": a.anomaly_score,
            "raw_decision_score": a.raw_decision_score,
            "severity": a.severity,
            "unusual_features": a.unusual_features,
            "investigation_status": a.investigation_status,
            "model_version": a.model_version,
            "model_status": a.model_status,
            "explanation": a.explanation,
            "recommended_actions": a.recommended_actions,
            "is_synthetic": a.is_synthetic,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        })
    return {"items": items, "total": len(items)}


@router.patch("/anomalies/{anomaly_id}")
def update_anomaly_status(
    anomaly_id: str,
    payload: AnomalyStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(AnomalyResult).filter(AnomalyResult.id == anomaly_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Anomaly record not found.")
    row.investigation_status = payload.investigation_status
    db.commit()
    return {"id": row.id, "investigation_status": row.investigation_status}
