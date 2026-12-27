"""Safe Cyber Defense Simulator endpoints (strictly synthetic scenarios)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, record_audit_log
from app.database.session import get_db
from app.models.entities import SimulationEvent, SimulationSession, User
from app.schemas import SimulationRunRequest
from app.services.simulator import list_scenarios, run_simulation

router = APIRouter(prefix="/simulator", tags=["Cyber Defense Simulator"])


@router.get("/scenarios")
def get_scenarios(current_user: User = Depends(get_current_user)):
    return {"items": list_scenarios(), "is_synthetic": True}


@router.get("/sessions")
def list_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SimulationSession)
        .filter(SimulationSession.user_id == current_user.id)
        .order_by(SimulationSession.created_at.desc())
        .limit(30)
        .all()
    )
    return {
        "items": [
            {
                "id": s.id,
                "scenario_key": s.scenario_key,
                "scenario_title": s.scenario_title,
                "status": s.status,
                "score": s.score,
                "is_synthetic": s.is_synthetic,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in rows
        ]
    }


@router.post("/sessions", status_code=status.HTTP_201_CREATED)
def start_simulation(
    payload: SimulationRunRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        result = run_simulation(payload.scenario_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sess = SimulationSession(
        user_id=current_user.id,
        scenario_key=result["scenario_key"],
        scenario_title=result["scenario_title"],
        status="completed",
        summary=result["summary"],
        ai_findings=result["ai_findings"],
        recommended_workflow=result["recommended_workflow"],
        final_assessment=result["final_assessment"],
        score=result["score"],
        is_synthetic=True,
    )
    db.add(sess)
    db.flush()

    for ev in result["events"]:
        db.add(
            SimulationEvent(
                session_id=sess.id,
                sequence_order=ev["sequence_order"],
                event_title=ev["event_title"],
                event_type=ev["event_type"],
                description=ev["description"],
                severity=ev["severity"],
                payload=ev["payload"],
            )
        )
    db.commit()
    db.refresh(sess)

    record_audit_log(
        db, "simulator.run", user=current_user, resource_type="simulation_session",
        resource_id=sess.id, request=request, details={"scenario": payload.scenario_key},
    )
    return _serialize_session(sess)


@router.get("/sessions/{session_id}")
def get_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sess = db.query(SimulationSession).filter(SimulationSession.id == session_id).first()
    if sess is None:
        raise HTTPException(status_code=404, detail="Simulation session not found.")
    return _serialize_session(sess)


def _serialize_session(sess: SimulationSession) -> dict:
    return {
        "id": sess.id,
        "scenario_key": sess.scenario_key,
        "scenario_title": sess.scenario_title,
        "status": sess.status,
        "summary": sess.summary,
        "ai_findings": sess.ai_findings,
        "recommended_workflow": sess.recommended_workflow,
        "final_assessment": sess.final_assessment,
        "score": sess.score,
        "is_synthetic": sess.is_synthetic,
        "created_at": sess.created_at.isoformat() if sess.created_at else None,
        "events": [
            {
                "id": e.id,
                "sequence_order": e.sequence_order,
                "event_title": e.event_title,
                "event_type": e.event_type,
                "description": e.description,
                "severity": e.severity,
                "payload": e.payload,
            }
            for e in sorted(sess.events, key=lambda x: x.sequence_order)
        ],
    }
