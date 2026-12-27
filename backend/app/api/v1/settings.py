"""Settings, provider status (no secrets exposed!), and audit log endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.ai.model_manager import get_model_manager
from app.core.config import get_settings
from app.core.deps import get_current_user, require_roles
from app.database.session import get_db
from app.models.entities import AuditLog, User
from app.services.threat_intel import get_source_statuses

router = APIRouter(prefix="/settings", tags=["Settings"])


@router.get("/providers")
def get_providers(current_user: User = Depends(get_current_user)):
    s = get_settings()
    llm_providers = [
        {
            "name": "gemini",
            "display_name": "Google Gemini API",
            "type": "llm",
            "configured": bool(s.gemini_api_key),
            "model": s.gemini_model,
            "status": "configured" if s.gemini_api_key else "not_configured",
        },
        {
            "name": "openai",
            "display_name": "OpenAI API",
            "type": "llm",
            "configured": bool(s.openai_api_key),
            "model": s.openai_model,
            "status": "configured" if s.openai_api_key else "not_configured",
        },
        {
            "name": "local_llm",
            "display_name": "Local Hosted LLM",
            "type": "llm",
            "configured": bool(s.local_llm_base_url and s.local_llm_model),
            "model": s.local_llm_model or None,
            "status": "configured" if (s.local_llm_base_url and s.local_llm_model) else "not_configured",
        },
    ]
    return {
        "llm_providers": llm_providers,
        "copilot_mode": (
            "gemini" if s.gemini_api_key else
            ("openai" if s.openai_api_key else
             ("local_llm" if (s.local_llm_base_url and s.local_llm_model) else "deterministic_fallback"))
        ),
        "threat_intel_sources": get_source_statuses(),
        "risk_weights": s.get_risk_weights(),
        "security": {
            "auth": "JWT + Argon2id password hashing",
            "ssrf_protection": "Enabled (private/loopback/reserved IPs blocked)",
            "file_execution": "Disabled (plain-text indicator extraction only)",
            "external_intelligence_enabled": s.enable_external_intelligence,
            "max_upload_size_mb": s.max_upload_size_mb,
            "rate_limit_per_minute": s.rate_limit_per_minute,
        },
        "models": get_model_manager().get_health(),
    }


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": r.id,
                "user_email": r.user_email,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "ip_address": r.ip_address,
                "status": r.status,
                "details": r.details,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "total": len(rows),
    }
