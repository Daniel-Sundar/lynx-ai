"""Autonomous defense: policy, proposed/active blocks, and the blocklist feed."""

from __future__ import annotations

import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import record_audit_log, require_roles
from app.database.session import get_db
from app.models.entities import DefenseAction, User
from app.services.defense import clean_target, feed_lines, get_policy, set_policy

router = APIRouter(prefix="/defense", tags=["Autonomous Defense"])
staff = require_roles("admin", "analyst")

# decision -> (statuses it applies to, resulting status)
TRANSITIONS = {
    "approve": (("proposed", "dismissed", "reverted"), "active"),
    "dismiss": (("proposed",), "dismissed"),
    "revert": (("active",), "reverted"),
}


class PolicyUpdate(BaseModel):
    mode: Literal["off", "approve", "auto"] | None = None
    block_threshold: int | None = Field(default=None, ge=60, le=100)
    incident_threshold: int | None = Field(default=None, ge=50, le=100)


class ManualBlock(BaseModel):
    target_type: Literal["domain", "url", "ip", "email", "account"]
    target_value: str = Field(min_length=2, max_length=2048)
    reason: str = Field(default="Blocked by an analyst", max_length=500)


def _out(a: DefenseAction) -> dict:
    return {
        "id": a.id, "target_type": a.target_type, "target_value": a.target_value, "status": a.status, "origin": a.origin,
        "reason": a.reason, "risk_score": a.risk_score, "analysis_id": a.analysis_id, "incident_id": a.incident_id,
        "decided_by": a.decided_by, "created_at": a.created_at.isoformat(), "updated_at": a.updated_at.isoformat(),
    }


@router.get("")
def overview(
    status_filter: str | None = Query(default=None, alias="status"),
    _user: User = Depends(staff), db: Session = Depends(get_db),
):
    q = db.query(DefenseAction)
    if status_filter:
        q = q.filter(DefenseAction.status == status_filter)
    counts = dict(db.query(DefenseAction.status, func.count()).group_by(DefenseAction.status).all())
    return {
        "policy": get_policy(db),
        "counts": {s: counts.get(s, 0) for s in ("proposed", "active", "dismissed", "reverted")},
        "feed_enabled": bool(get_settings().blocklist_feed_token),
        "items": [_out(a) for a in q.order_by(DefenseAction.created_at.desc()).limit(200)],
    }


@router.patch("/policy")
def update_policy(
    payload: PolicyUpdate, request: Request, user: User = Depends(require_roles("admin")), db: Session = Depends(get_db),
):
    changes = payload.model_dump(exclude_none=True)
    policy = set_policy(db, changes)
    record_audit_log(db, "defense.policy_update", user=user, resource_type="defense_policy", request=request, details=changes)
    return policy


@router.post("/actions", status_code=status.HTTP_201_CREATED)
def block_manually(payload: ManualBlock, request: Request, user: User = Depends(staff), db: Session = Depends(get_db)):
    try:
        value = clean_target(payload.target_type, payload.target_value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    action = (
        db.query(DefenseAction)
        .filter(DefenseAction.target_type == payload.target_type, DefenseAction.target_value == value)
        .order_by(DefenseAction.created_at.desc())
        .first()
    )
    if action is None:
        action = DefenseAction(target_type=payload.target_type, target_value=value, origin="manual")
        db.add(action)
    action.status, action.reason, action.decided_by = "active", payload.reason, user.email
    db.commit()
    record_audit_log(db, "defense.block", user=user, resource_type="defense_action", resource_id=action.id, request=request, details={"type": action.target_type})
    return _out(action)


@router.post("/actions/{action_id}/{decision}")
def decide(
    action_id: str, decision: Literal["approve", "dismiss", "revert"], request: Request,
    user: User = Depends(staff), db: Session = Depends(get_db),
):
    action = db.get(DefenseAction, action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="Defense action not found.")
    allowed, new_status = TRANSITIONS[decision]
    if action.status not in allowed:
        raise HTTPException(status_code=409, detail=f"Cannot {decision} an action that is {action.status}.")
    action.status, action.decided_by = new_status, user.email
    db.commit()
    record_audit_log(db, f"defense.{decision}", user=user, resource_type="defense_action", resource_id=action.id, request=request)
    return _out(action)


@router.get("/feed/{fmt}", response_class=PlainTextResponse)
def blocklist_feed(fmt: Literal["hosts", "domains", "ips"], token: str = Query(default=""), db: Session = Depends(get_db)):
    """Blocklist for DNS filters and firewalls, which cannot sign in, so it uses its own token."""
    expected = get_settings().blocklist_feed_token
    if not expected or not secrets.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(status_code=404, detail="Not found.")
    return "\n".join([f"# LYNX AI blocklist ({fmt})", *feed_lines(db, fmt)]) + "\n"
