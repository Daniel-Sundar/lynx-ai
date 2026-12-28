"""AI Security Copilot chat & conversation history endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, record_audit_log
from app.core.security import utcnow
from app.database.session import get_db
from app.models.entities import (
    Analysis,
    AnomalyResult,
    CopilotConversation,
    CopilotMessage,
    DefenseAction,
    Incident,
    User,
)
from app.schemas import CopilotChatRequest
from app.services.copilot import generate_copilot_reply
from app.services.scanner import visible_analyses, visible_incidents

router = APIRouter(prefix="/copilot", tags=["AI Copilot"])


@router.post("/chat")
async def copilot_chat(
    payload: CopilotChatRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    convo = None
    if payload.conversation_id:
        convo = (
            db.query(CopilotConversation)
            .filter(
                CopilotConversation.id == payload.conversation_id,
                CopilotConversation.user_id == current_user.id,
            )
            .first()
        )
        if convo is None:
            raise HTTPException(status_code=404, detail="Conversation not found.")
    else:
        title = payload.message.strip()[:80]
        convo = CopilotConversation(
            user_id=current_user.id,
            title=title,
            context_analysis_id=payload.context_analysis_id,
            context_incident_id=payload.context_incident_id,
        )
        db.add(convo)
        db.flush()

    analysis_id = payload.context_analysis_id or convo.context_analysis_id
    incident_id = payload.context_incident_id or convo.context_incident_id
    convo.context_analysis_id = analysis_id
    convo.context_incident_id = incident_id

    context_bundle: dict = {}
    if analysis_id:
        a = visible_analyses(db, current_user).filter(Analysis.id == analysis_id).first()
        if a:
            context_bundle["analysis"] = {
                "id": a.id,
                "analysis_type": a.analysis_type,
                "input_summary": a.input_summary,
                "classification": a.classification,
                "risk_score": a.risk_score,
                "severity": a.severity,
                "confidence": a.confidence,
                "model_name": a.model_name,
                "model_version": a.model_version,
                "model_status": a.model_status,
                "is_synthetic": a.is_synthetic,
                "evidence": a.evidence,
                "indicators": a.indicators,
                "explanation": a.explanation,
                "recommendations": a.recommendations,
                "limitations": a.limitations,
                "attack_story": (a.raw_result or {}).get("attack_story"),
                "related": (a.raw_result or {}).get("related", []),
                "defense": (a.raw_result or {}).get("defense"),
            }
    if incident_id:
        inc = visible_incidents(db, current_user).filter(Incident.id == incident_id).first()
        if inc:
            context_bundle["incident"] = {
                "id": inc.id,
                "title": inc.title,
                "status": inc.status,
                "severity": inc.severity,
                "category": inc.category,
                "description": inc.description,
                "related_indicators": inc.related_indicators,
                "is_synthetic": inc.is_synthetic,
            }

    # Include lightweight live SOC summary counts
    all_a = visible_analyses(db, current_user).all()
    context_bundle["overview"] = {
        "total_analyses": len(all_a),
        "synthetic_analyses": sum(1 for x in all_a if x.is_synthetic),
        "threats_detected": sum(1 for x in all_a if x.severity in ("high", "critical")),
        "critical_alerts": sum(1 for x in all_a if x.severity == "critical"),
        "open_incidents": visible_incidents(db, current_user).filter(Incident.status.in_(["New", "Investigating"])).count(),
        "active_blocks": db.query(DefenseAction).filter(DefenseAction.status == "active").count(),
        "behavioral_anomalies": db.query(AnomalyResult).filter(AnomalyResult.is_anomaly.is_(True)).count(),
    }

    history = [
        {"role": m.role, "content": m.content}
        for m in sorted(convo.messages, key=lambda x: x.created_at)[-6:]
    ]
    user_msg = CopilotMessage(
        conversation_id=convo.id,
        role="user",
        content=payload.message.strip(),
        provider="user",
    )
    db.add(user_msg)
    db.flush()

    reply = await generate_copilot_reply(payload.message.strip(), context_bundle, history)
    assistant_msg = CopilotMessage(
        conversation_id=convo.id,
        role="assistant",
        content=reply["content"],
        provider=reply["provider"],
        citations=reply.get("citations", []),
        safety_notes=reply.get("safety_notes", []),
    )
    db.add(assistant_msg)
    convo.provider_used = reply["provider"]
    convo.updated_at = utcnow()
    db.commit()
    db.refresh(assistant_msg)

    record_audit_log(
        db, "copilot.chat", user=current_user, resource_type="copilot_conversation",
        resource_id=convo.id, request=request, details={"provider": reply["provider"]},
    )

    return {
        "conversation_id": convo.id,
        "provider": reply["provider"],
        "message": {
            "id": assistant_msg.id,
            "role": assistant_msg.role,
            "content": assistant_msg.content,
            "provider": assistant_msg.provider,
            "citations": assistant_msg.citations,
            "safety_notes": assistant_msg.safety_notes,
            "created_at": assistant_msg.created_at.isoformat(),
        },
    }


@router.get("/conversations")
def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(CopilotConversation)
        .filter(CopilotConversation.user_id == current_user.id)
        .order_by(CopilotConversation.updated_at.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": c.id,
                "title": c.title,
                "provider_used": c.provider_used,
                "context_analysis_id": c.context_analysis_id,
                "context_incident_id": c.context_incident_id,
                "messages_count": len(c.messages),
                "updated_at": c.updated_at.isoformat() if c.updated_at else None,
            }
            for c in rows
        ]
    }


@router.get("/conversations/{conversation_id}")
def get_conversation(
    conversation_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    convo = (
        db.query(CopilotConversation)
        .filter(
            CopilotConversation.id == conversation_id,
            CopilotConversation.user_id == current_user.id,
        )
        .first()
    )
    if convo is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return {
        "id": convo.id,
        "title": convo.title,
        "provider_used": convo.provider_used,
        "context_analysis_id": convo.context_analysis_id,
        "context_incident_id": convo.context_incident_id,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "provider": m.provider,
                "citations": m.citations or [],
                "safety_notes": m.safety_notes or [],
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in sorted(convo.messages, key=lambda x: x.created_at)
        ],
    }
