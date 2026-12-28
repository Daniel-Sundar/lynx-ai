"""Threat Intelligence indicator records, optional lookup, and source status endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, record_audit_log, require_roles
from app.database.session import get_db
from app.models.entities import ThreatIndicator, User
from app.schemas import IntelLookupRequest
from app.services.threat_intel import get_source_statuses, lookup_indicator

router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence"])


@router.get("/sources")
def intelligence_sources(current_user: User = Depends(get_current_user)):
    return {"sources": get_source_statuses()}


@router.get("/indicators")
def list_indicators(
    indicator_type: str | None = None,
    reputation: str | None = None,
    search: str | None = None,
    include_synthetic: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    q = db.query(ThreatIndicator)
    if not include_synthetic:
        q = q.filter(ThreatIndicator.is_synthetic.is_(False))
    if indicator_type:
        q = q.filter(ThreatIndicator.indicator_type == indicator_type)
    if reputation:
        q = q.filter(ThreatIndicator.reputation == reputation)
    if search:
        q = q.filter(ThreatIndicator.indicator_value.ilike(f"%{search.strip()}%"))

    rows = q.order_by(ThreatIndicator.retrieved_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "indicator_value": ind.indicator_value,
                "reputation": ind.reputation,
                "severity": ind.severity,
                "confidence": ind.confidence,
                "source": ind.source,
                "source_reference": ind.source_reference,
                "tags": ind.tags or [],
                "is_synthetic": ind.is_synthetic,
                "first_seen_at": ind.first_seen_at.isoformat() if ind.first_seen_at else None,
                "last_seen_at": ind.last_seen_at.isoformat() if ind.last_seen_at else None,
                "retrieved_at": ind.retrieved_at.isoformat() if ind.retrieved_at else None,
            }
            for ind in rows
        ],
        "total": len(rows),
    }


@router.post("/lookup")
async def lookup(
    payload: IntelLookupRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    try:
        res = await lookup_indicator(
            db,
            indicator_type=payload.indicator_type,
            value=payload.value,
            authorize_external=payload.authorize_external_lookup,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        "intelligence.lookup",
        user=current_user,
        resource_type="indicator",
        request=request,
        details={
            "indicator_type": payload.indicator_type,
            "external_authorized": payload.authorize_external_lookup,
        },
    )
    return res
