"""Threat Relationship Graph endpoints formatted for React Flow."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import require_roles
from app.database.session import get_db
from app.models.entities import ThreatIndicator, ThreatRelationship, User

router = APIRouter(prefix="/graph", tags=["Threat Graph"])

TYPE_RING_INDEX = {
    "incident": 0,
    "email": 1,
    "url": 2,
    "domain": 3,
    "ip": 4,
    "event": 5,
    "hash": 5,
}


@router.get("")
def get_graph(
    indicator_type: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    ind_q = db.query(ThreatIndicator)
    if not include_synthetic:
        ind_q = ind_q.filter(ThreatIndicator.is_synthetic.is_(False))
    if indicator_type:
        ind_q = ind_q.filter(ThreatIndicator.indicator_type == indicator_type)
    if severity:
        ind_q = ind_q.filter(ThreatIndicator.severity == severity)
    if search:
        ind_q = ind_q.filter(ThreatIndicator.indicator_value.ilike(f"%{search.strip()}%"))

    indicators = ind_q.limit(200).all()
    node_ids = {ind.id for ind in indicators}

    rel_q = db.query(ThreatRelationship)
    if not include_synthetic:
        rel_q = rel_q.filter(ThreatRelationship.is_synthetic.is_(False))
    relationships = [
        r for r in rel_q.limit(400).all()
        if r.source_indicator_id in node_ids and r.target_indicator_id in node_ids
    ]

    # Deterministic radial-column layout so graph looks structured immediately
    grouped: dict[int, list[ThreatIndicator]] = {}
    for ind in indicators:
        col = TYPE_RING_INDEX.get(ind.indicator_type, 3)
        grouped.setdefault(col, []).append(ind)

    nodes = []
    for ind in indicators:
        col = TYPE_RING_INDEX.get(ind.indicator_type, 3)
        col_list = grouped[col]
        row_idx = col_list.index(ind)
        n = len(col_list)
        x = col * 240 + 40
        y = (row_idx * 145) + 40 + (0 if n % 2 == 1 else 25) + int(math.sin(col) * 18)

        nodes.append({
            "id": ind.id,
            "type": "threatNode",
            "position": {"x": x, "y": y},
            "data": {
                "label": ind.indicator_value if len(ind.indicator_value) <= 36 else ind.indicator_value[:33] + "...",
                "fullValue": ind.indicator_value,
                "indicatorType": ind.indicator_type,
                "reputation": ind.reputation,
                "severity": ind.severity,
                "confidence": ind.confidence,
                "source": ind.source,
                "tags": ind.tags or [],
                "isSynthetic": ind.is_synthetic,
                "firstSeenAt": ind.first_seen_at.isoformat() if ind.first_seen_at else None,
                "lastSeenAt": ind.last_seen_at.isoformat() if ind.last_seen_at else None,
            },
        })

    edges = [
        {
            "id": r.id,
            "source": r.source_indicator_id,
            "target": r.target_indicator_id,
            "label": r.relationship_type.replace("_", " "),
            "animated": r.relationship_type in ("contains_url", "linked_to_incident"),
            "data": {
                "relationshipType": r.relationship_type,
                "weight": r.weight,
                "description": r.description,
                "isSynthetic": r.is_synthetic,
                "analysisId": r.analysis_id,
                "incidentId": r.incident_id,
            },
        }
        for r in relationships
    ]

    return {
        "nodes": nodes,
        "edges": edges,
        "contains_synthetic_data": any(ind.is_synthetic for ind in indicators),
        "counts": {"nodes": len(nodes), "edges": len(edges)},
    }


@router.get("/relationships")
def list_relationships(
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    q = db.query(ThreatRelationship)
    if not include_synthetic:
        q = q.filter(ThreatRelationship.is_synthetic.is_(False))
    rows = q.order_by(ThreatRelationship.created_at.desc()).limit(200).all()
    return {
        "items": [
            {
                "id": r.id,
                "source_indicator_id": r.source_indicator_id,
                "target_indicator_id": r.target_indicator_id,
                "relationship_type": r.relationship_type,
                "weight": r.weight,
                "description": r.description,
                "is_synthetic": r.is_synthetic,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "total": len(rows),
    }
