"""Incident Management CRUD, notes, assignment, and audit trail endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, record_audit_log, require_roles
from app.core.security import utcnow
from app.database.session import get_db
from app.models.entities import Analysis, Incident, IncidentNote, User
from app.services.defense import is_staff
from app.services.scanner import visible_analyses, visible_incidents
from app.schemas import IncidentCreateRequest, IncidentNoteRequest, IncidentUpdateRequest

router = APIRouter(prefix="/incidents", tags=["Incidents"])
staff = require_roles("admin", "analyst")


def _serialize_incident(inc: Incident, db: Session, include_notes: bool = False) -> dict:
    assignee_name = None
    if inc.assigned_user_id:
        u = db.query(User).filter(User.id == inc.assigned_user_id).first()
        assignee_name = u.full_name if u else None
    data = {
        "id": inc.id,
        "title": inc.title,
        "description": inc.description,
        "status": inc.status,
        "severity": inc.severity,
        "category": inc.category,
        "source": inc.source,
        "related_analysis_id": inc.related_analysis_id,
        "assigned_user_id": inc.assigned_user_id,
        "assigned_user_name": assignee_name,
        "created_by_user_id": inc.created_by_user_id,
        "resolution_notes": inc.resolution_notes,
        "related_indicators": inc.related_indicators or [],
        "is_synthetic": inc.is_synthetic,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "notes_count": len(inc.notes),
    }
    if include_notes:
        data["notes"] = [
            {
                "id": n.id,
                "author_name": n.author_name,
                "content": n.content,
                "note_type": n.note_type,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in sorted(inc.notes, key=lambda x: x.created_at)
        ]
    return data


@router.get("/assignees")
def list_assignees(current_user: User = Depends(staff), db: Session = Depends(get_db)):
    users = db.query(User).filter(User.is_active.is_(True)).all()
    return {
        "items": [
            {"id": u.id, "full_name": u.full_name, "email": u.email, "role": u.role.name if u.role else "viewer"}
            for u in users
        ]
    }


@router.get("")
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    search: str | None = None,
    include_synthetic: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = visible_incidents(db, current_user)
    if not include_synthetic:
        q = q.filter(Incident.is_synthetic.is_(False))
    if status_filter:
        q = q.filter(Incident.status == status_filter)
    if severity:
        q = q.filter(Incident.severity == severity)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter((Incident.title.ilike(term)) | (Incident.description.ilike(term)))

    rows = q.order_by(Incident.updated_at.desc()).all()
    return {"items": [_serialize_incident(r, db) for r in rows], "total": len(rows)}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.related_analysis_id:
        if visible_analyses(db, current_user).filter(Analysis.id == payload.related_analysis_id).first() is None:
            raise HTTPException(status_code=404, detail="Related analysis not found.")

    if payload.assigned_user_id:
        if db.query(User).filter(User.id == payload.assigned_user_id).first() is None:
            raise HTTPException(status_code=404, detail="Assigned user not found.")

    inc = Incident(
        title=payload.title.strip(),
        description=payload.description.strip(),
        status="New",
        severity=payload.severity,
        category=payload.category.strip(),
        source=payload.source.strip(),
        related_analysis_id=payload.related_analysis_id,
        # A viewer can report an incident but not choose who handles it.
        assigned_user_id=(payload.assigned_user_id or current_user.id) if is_staff(current_user) else None,
        created_by_user_id=current_user.id,
        related_indicators=payload.related_indicators,
        is_synthetic=payload.is_synthetic,
    )
    db.add(inc)
    db.flush()
    db.add(
        IncidentNote(
            incident_id=inc.id,
            author_user_id=current_user.id,
            author_name=current_user.full_name,
            content=f"Incident created with severity '{inc.severity.upper()}' in category '{inc.category}'.",
            note_type="system",
        )
    )
    db.commit()
    db.refresh(inc)
    record_audit_log(
        db, "incident.create", user=current_user, resource_type="incident", resource_id=inc.id,
        request=request, details={"severity": inc.severity, "category": inc.category},
    )
    return _serialize_incident(inc, db, include_notes=True)


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = visible_incidents(db, current_user).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return _serialize_incident(inc, db, include_notes=True)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    request: Request,
    current_user: User = Depends(staff),
    db: Session = Depends(get_db),
):
    inc = visible_incidents(db, current_user).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    changes = []
    if payload.title is not None and payload.title.strip() != inc.title:
        inc.title = payload.title.strip()
        changes.append("title updated")
    if payload.description is not None:
        inc.description = payload.description.strip()
    if payload.severity is not None and payload.severity != inc.severity:
        changes.append(f"severity: {inc.severity} -> {payload.severity}")
        inc.severity = payload.severity
    if payload.category is not None:
        inc.category = payload.category.strip()
    if payload.resolution_notes is not None:
        inc.resolution_notes = payload.resolution_notes.strip()
    if payload.status is not None and payload.status != inc.status:
        changes.append(f"status: {inc.status} -> {payload.status}")
        inc.status = payload.status
    if payload.assigned_user_id is not None and payload.assigned_user_id != inc.assigned_user_id:
        u = db.query(User).filter(User.id == payload.assigned_user_id).first()
        if u is None:
            raise HTTPException(status_code=404, detail="Assigned user not found.")
        changes.append(f"assigned to {u.full_name}")
        inc.assigned_user_id = u.id

    inc.updated_at = utcnow()
    if changes:
        db.add(
            IncidentNote(
                incident_id=inc.id,
                author_user_id=current_user.id,
                author_name=current_user.full_name,
                content="Updated: " + "; ".join(changes) + ".",
                note_type="status_change",
            )
        )
    db.commit()
    db.refresh(inc)
    record_audit_log(
        db, "incident.update", user=current_user, resource_type="incident", resource_id=inc.id,
        request=request, details={"changes": changes},
    )
    return _serialize_incident(inc, db, include_notes=True)


@router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteRequest,
    request: Request,
    current_user: User = Depends(staff),
    db: Session = Depends(get_db),
):
    inc = visible_incidents(db, current_user).filter(Incident.id == incident_id).first()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    note = IncidentNote(
        incident_id=inc.id,
        author_user_id=current_user.id,
        author_name=current_user.full_name,
        content=payload.content.strip(),
        note_type="comment",
    )
    inc.updated_at = utcnow()
    db.add(note)
    db.commit()
    db.refresh(note)
    record_audit_log(
        db, "incident.add_note", user=current_user, resource_type="incident", resource_id=inc.id, request=request
    )
    return {
        "id": note.id,
        "author_name": note.author_name,
        "content": note.content,
        "note_type": note.note_type,
        "created_at": note.created_at.isoformat() if note.created_at else None,
    }
