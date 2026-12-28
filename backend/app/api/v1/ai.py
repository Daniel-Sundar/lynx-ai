"""AI Threat Analysis, file indicator extraction, model registry, and metrics endpoints."""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.ai.model_manager import get_model_manager
from app.ai.risk_engine import compute_combined_risk, score_to_severity
from app.core.deps import get_current_user, record_audit_log, require_roles
from app.core.security import utcnow
from app.core.ssrf import defang_url
from app.database.session import get_db
from app.models.entities import Analysis, AnomalyResult, BehavioralEvent, ModelRegistry, ThreatIndicator, ThreatRelationship, User
from app.schemas import (
    BehaviorEventInput,
    CombinedAnalyzeRequest,
    EmailAnalyzeRequest,
    URLAnalyzeRequest,
)
from app.core.config import get_settings
from app.services.file_parser import extract_safe_text_and_indicators, read_safe_text
from app.services.playbook import log_story, pick_story
from app.services.scanner import (
    complete,
    link_entities,
    link_evidence,
    link_targets,
    not_checked,
    require_result,
    scan_links,
    scan_url,
    visible_analyses,
)
from app.services.threat_intel import lookup_indicator

router = APIRouter(prefix="/ai", tags=["AI Analysis"])


def _upsert_indicator(
    db: Session,
    ind_type: str,
    val: str,
    reputation: str,
    severity: str,
    source: str,
    confidence: float | None = None,
) -> ThreatIndicator:
    clean = val[:1000]
    row = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.indicator_type == ind_type,
            ThreatIndicator.indicator_value == clean,
            ThreatIndicator.source == source,
        )
        .first()
    )
    if row is None:
        row = ThreatIndicator(
            indicator_type=ind_type,
            indicator_value=clean,
            reputation=reputation,
            severity=severity,
            confidence=confidence,
            source=source,
            is_synthetic=False,
        )
        db.add(row)
        db.flush()
    elif not row.is_synthetic:
        row.reputation, row.severity, row.confidence = reputation, severity, confidence
        row.last_seen_at = utcnow()
    return row


def _serialize_analysis(a: Analysis) -> dict:
    return {
        "id": a.id,
        "analysis_type": a.analysis_type,
        "input_summary": a.input_summary,
        "target_value": a.target_value,
        "classification": a.classification,
        "risk_score": a.risk_score,
        "severity": a.severity,
        "confidence": a.confidence,
        "confidence_type": a.confidence_type,
        "model_name": a.model_name,
        "model_version": a.model_version,
        "model_status": a.model_status,
        "is_synthetic": a.is_synthetic,
        "evidence": a.evidence,
        "indicators": a.indicators,
        "explanation": a.explanation,
        "recommendations": a.recommendations,
        "signal_breakdown": a.signal_breakdown,
        "limitations": a.limitations,
        "raw_result": a.raw_result,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


@router.get("/analyses")
def list_analyses(
    analysis_type: str | None = None,
    q: str = Query(default="", max_length=200, description="Words from the link, subject or sender"),
    level: Literal["danger", "careful", "clear"] | None = None,
    include_synthetic: bool = True,
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = visible_analyses(db, current_user)
    if analysis_type:
        query = query.filter(Analysis.analysis_type == analysis_type)
    if not include_synthetic:
        query = query.filter(Analysis.is_synthetic.is_(False))
    for word in q.split()[:8]:
        query = query.filter(
            Analysis.input_summary.icontains(word, autoescape=True) | Analysis.target_value.icontains(word, autoescape=True)
        )
    if level == "danger":
        query = query.filter(Analysis.risk_score >= 50)
    elif level == "careful":
        query = query.filter(Analysis.risk_score >= 25, Analysis.risk_score < 50)
    elif level == "clear":
        query = query.filter(Analysis.risk_score < 25)
    total = query.count()
    rows = query.order_by(Analysis.created_at.desc()).limit(min(200, max(1, limit))).all()
    return {"items": [_serialize_analysis(r) for r in rows], "total": total}


@router.get("/analyses/{analysis_id}")
def get_analysis(
    analysis_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = visible_analyses(db, current_user).filter(Analysis.id == analysis_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return _serialize_analysis(row)


@router.post("/analyze-url")
async def analyze_url(
    payload: URLAnalyzeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    mgr = get_model_manager()
    mgr.ensure_loaded()
    try:
        res = scan_url(db, payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    intel_result = None
    intel_score = None
    if payload.enrich_intelligence:
        try:
            intel_result = await lookup_indicator(
                db, "url", res["normalized_url"], authorize_external=True
            )
            intel_score = intel_result.get("intel_score")
        except ValueError as exc:
            intel_result = {"error": str(exc), "intel_score": None}

    risk = compute_combined_risk(url_score=res["risk_score"], threat_intel_score=intel_score)
    require_result(risk, res)
    final_score, final_severity = risk["risk_score"], risk["severity"]

    domain = urlparse(res["normalized_url"]).hostname or ""
    indicators = [d for d in (domain, res["defanged_url"]) if d]

    analysis = Analysis(
        user_id=current_user.id,
        analysis_type="url",
        input_summary=res["defanged_url"][:480],
        target_value=res["normalized_url"],
        classification="phishing" if final_score >= 50 else "legitimate",
        risk_score=final_score,
        severity=final_severity,
        confidence=res["confidence"],
        confidence_type=res["confidence_type"],
        model_name=res["model_name"],
        model_version=res["model_version"],
        model_status=res["model_status"],
        is_synthetic=False,
        evidence=res["evidence"],
        indicators=indicators,
        explanation=(
            "Only the web address was checked; the page was never opened. "
            f"{risk['explanation']}"
        ),
        recommendations=res["recommendations"],
        signal_breakdown=risk["available_signals"],
        limitations=res["limitations"],
        raw_result={**res, "threat_intelligence": intel_result, "risk_engine": risk},
    )
    db.add(analysis)
    db.flush()

    # Record real stored indicator relationship
    if domain:
        rep = "malicious" if res["prediction"] == "phishing" and final_score >= 70 else ("suspicious" if res["prediction"] == "phishing" else "benign")
        url_ind = _upsert_indicator(db, "url", res["normalized_url"], rep, final_severity, "LYNX URL Detector", res["confidence"])
        dom_ind = _upsert_indicator(db, "domain", domain, rep, final_severity, "LYNX URL Detector", res["confidence"])
        if url_ind.id != dom_ind.id:
            db.add(
                ThreatRelationship(
                    source_indicator_id=url_ind.id,
                    target_indicator_id=dom_ind.id,
                    relationship_type="hosted_on",
                    weight=1.0,
                    description=f"Normalized URL belongs to host '{domain}'.",
                    analysis_id=analysis.id,
                    is_synthetic=False,
                )
            )
    complete(
        db, analysis, current_user, pick_story(url={**res, "risk_score": final_score}), link_entities([res]),
        link_targets([res], message_is_suspicious=(intel_score or 0) >= 70),
    )
    record_audit_log(
        db, "ai.analyze_url", user=current_user, resource_type="analysis", resource_id=analysis.id,
        request=request, details={"classification": analysis.classification, "severity": analysis.severity},
    )
    return _serialize_analysis(analysis)


@router.post("/analyze-email")
def analyze_email(
    payload: EmailAnalyzeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    mgr = get_model_manager()
    mgr.ensure_loaded()
    res = mgr.email_detector.predict(
        subject=payload.subject,
        body=payload.body,
        sender=payload.sender,
        urls=payload.urls,
    )
    links = scan_links(db, res.get("extracted_urls", []))
    link_score = links[0]["risk_score"] if links else None
    risk = compute_combined_risk(url_score=link_score, email_score=res["risk_score"])
    require_result(risk, res)
    final_score, final_severity = risk["risk_score"], risk["severity"]

    summary = f"Subject: {payload.subject.strip()}" if payload.subject.strip() else payload.body.strip()[:120]
    analysis = Analysis(
        user_id=current_user.id,
        analysis_type="email",
        input_summary=summary[:480],
        target_value=payload.sender or summary[:240],
        classification="phishing" if final_score >= 50 else "legitimate",
        risk_score=final_score,
        severity=final_severity,
        confidence=res["confidence"],
        confidence_type=res["confidence_type"],
        model_name=res["model_name"],
        model_version=res["model_version"],
        model_status=res["model_status"],
        is_synthetic=False,
        evidence=[*not_checked(email=res), *link_evidence(links), *res["evidence"]],
        indicators=res["indicators"],
        explanation=(
            f"The wording was checked, along with {len(links)} link(s) found in the message. "
            f"{risk['explanation']}"
        ),
        recommendations=res["recommendations"],
        signal_breakdown=risk["available_signals"],
        limitations=res["limitations"],
        raw_result={**res, "risk_engine": risk, "link_results": links},
    )
    db.add(analysis)
    db.flush()

    # Store real relationship if both sender & extracted URL exist
    if payload.sender and links:
        rep = "suspicious" if final_score >= 50 else "unknown"
        em_ind = _upsert_indicator(db, "email", payload.sender.strip().lower(), rep, final_severity, "LYNX Email Detector", res["confidence"])
        for link in links[:5]:
            u_rep = "suspicious" if (link["risk_score"] or 0) >= 50 else "unknown"
            u_ind = _upsert_indicator(
                db, "url", link["normalized_url"], u_rep, score_to_severity(link["risk_score"]), "LYNX Email Detector", link["confidence"]
            )
            db.add(
                ThreatRelationship(
                    source_indicator_id=em_ind.id,
                    target_indicator_id=u_ind.id,
                    relationship_type="contains_url",
                    weight=0.9,
                    description="URL extracted from submitted email content.",
                    analysis_id=analysis.id,
                    is_synthetic=False,
                )
            )

    sender = payload.sender.strip().lower() if payload.sender else ""
    targets = link_targets(links, message_is_suspicious=(res["risk_score"] or 0) >= 50)
    if "@" in sender:
        targets.append(("email", sender, res["risk_score"] or 0.0, False))
    complete(db, analysis, current_user, pick_story(url=links[0] if links else None, email=res), [sender, *link_entities(links)], targets)
    record_audit_log(
        db, "ai.analyze_email", user=current_user, resource_type="analysis", resource_id=analysis.id,
        request=request, details={"classification": analysis.classification, "severity": analysis.severity},
    )
    return _serialize_analysis(analysis)


def behavior_targets(event: BehaviorEventInput, result: dict, score: float) -> list[tuple[str, str, float, bool]]:
    """Accounts and source addresses are only ever proposed: a person should confirm these."""
    if not result["is_anomaly"]:
        return []
    targets = [("account", event.actor_id, score, False)]
    if event.source_ip and event.failed_login_count >= 10:
        targets.append(("ip", event.source_ip, score, False))
    return targets


@router.post("/analyze-behavior")
def analyze_behavior(
    payload: BehaviorEventInput,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    mgr = get_model_manager()
    mgr.ensure_loaded()
    event_dict = payload.model_dump()
    res = mgr.anomaly_detector.predict(event_dict)

    risk = compute_combined_risk(behavior_score=res["anomaly_score"])
    require_result(risk, res)
    final_score, final_severity = risk["risk_score"], risk["severity"]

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

    analysis = Analysis(
        user_id=current_user.id,
        analysis_type="behavior",
        input_summary=f"Actor {payload.actor_id} — {payload.event_type} on {payload.resource}",
        target_value=f"actor={payload.actor_id}",
        classification=res["prediction"],
        risk_score=final_score,
        severity=final_severity,
        confidence=res["confidence"],
        confidence_type=res["confidence_type"],
        model_name=res["model_name"],
        model_version=res["model_version"],
        model_status=res["model_status"],
        is_synthetic=payload.is_synthetic,
        evidence=res["evidence"],
        indicators=[i for i in (payload.actor_id, payload.source_ip) if i],
        explanation=(
            "Behavioral anomaly score reflects statistical deviation from baseline activity, "
            f"NOT automatic proof of attack. {risk['explanation']}"
        ),
        recommendations=res["recommendations"],
        signal_breakdown=risk["available_signals"],
        limitations=res["limitations"],
        raw_result={**res, "risk_engine": risk, "event_id": event_row.id},
    )
    db.add(analysis)
    db.flush()

    anomaly_row = AnomalyResult(
        event_id=event_row.id,
        analysis_id=analysis.id,
        is_anomaly=bool(res["is_anomaly"]),
        anomaly_score=final_score,
        raw_decision_score=res.get("raw_decision_score"),
        severity=final_severity,
        unusual_features=res.get("unusual_features", []),
        investigation_status="open" if res["is_anomaly"] else "benign_baseline",
        model_version=res["model_version"],
        model_status=res["model_status"],
        explanation=analysis.explanation,
        recommended_actions=res["recommendations"],
        is_synthetic=payload.is_synthetic,
    )
    db.add(anomaly_row)
    story = pick_story(behavior={**res, "risk_score": final_score})
    complete(db, analysis, current_user, story, [payload.actor_id, payload.source_ip or ""], behavior_targets(payload, res, final_score))
    record_audit_log(
        db, "ai.analyze_behavior", user=current_user, resource_type="analysis", resource_id=analysis.id,
        request=request, details={"is_anomaly": res["is_anomaly"], "severity": final_severity},
    )
    return _serialize_analysis(analysis)


@router.post("/analyze-combined")
async def analyze_combined(
    payload: CombinedAnalyzeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not any([payload.url, payload.email_body, payload.text, payload.behavior_event]):
        raise HTTPException(
            status_code=400,
            detail="Provide at least one input: url, email_body, text, or behavior_event.",
        )

    mgr = get_model_manager()
    mgr.ensure_loaded()

    url_res = email_res = beh_res = intel_res = None
    url_score = email_score = beh_score = intel_score = None
    all_evidence: list[dict] = []
    all_indicators: list[str] = []
    all_recs: list[str] = []
    all_lims: list[str] = []

    if payload.url:
        try:
            url_res = scan_url(db, payload.url)
            url_score = url_res.get("risk_score")
            all_evidence.extend(url_res.get("evidence", [])[:4])
            all_indicators.append(defang_url(url_res["normalized_url"]))
            all_recs.extend(url_res.get("recommendations", [])[:2])
            all_lims.extend(url_res.get("limitations", [])[:1])
            if payload.enrich_intelligence:
                intel_res = await lookup_indicator(db, "url", url_res["normalized_url"], authorize_external=True)
                intel_score = intel_res.get("intel_score")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid URL: {exc}") from exc

    links: list[dict] = []
    body_text = payload.email_body or payload.text
    if body_text:
        email_res = mgr.email_detector.predict(
            subject=payload.email_subject or "",
            body=body_text,
            sender=payload.email_sender,
        )
        email_score = email_res.get("risk_score")
        links = scan_links(db, email_res.get("extracted_urls", []))
        if links and links[0]["risk_score"] is not None:
            url_score = max(url_score or 0.0, links[0]["risk_score"])
        all_evidence.extend(link_evidence(links))
        all_evidence.extend(email_res.get("evidence", [])[:4])
        all_indicators.extend(email_res.get("indicators", []))
        all_recs.extend(email_res.get("recommendations", [])[:2])
        all_lims.extend(email_res.get("limitations", [])[:1])

    if payload.behavior_event:
        beh_res = mgr.anomaly_detector.predict(payload.behavior_event.model_dump())
        beh_score = beh_res.get("anomaly_score")
        all_evidence.extend(beh_res.get("evidence", [])[:4])
        all_indicators.append(payload.behavior_event.actor_id)
        all_recs.extend(beh_res.get("recommendations", [])[:2])
        all_lims.extend(beh_res.get("limitations", [])[:1])

    risk = compute_combined_risk(
        url_score=url_score,
        email_score=email_score,
        threat_intel_score=intel_score,
        behavior_score=beh_score,
    )
    require_result(risk, url_res, email_res, beh_res)
    final_score, final_severity = risk["risk_score"], risk["severity"]

    summary_parts = []
    if payload.url:
        summary_parts.append("URL")
    if body_text:
        summary_parts.append("Email/Text")
    if payload.behavior_event:
        summary_parts.append("Behavior")

    analysis = Analysis(
        user_id=current_user.id,
        analysis_type="combined",
        input_summary=f"Unified multi-signal scan ({' + '.join(summary_parts)})",
        target_value=(payload.url or (payload.email_subject or body_text or "")[:120]),
        classification=risk["classification"],
        risk_score=final_score,
        severity=final_severity,
        confidence=round(final_score / 100.0, 4) if risk["risk_score"] is not None else None,
        confidence_type="weighted_signal_score",
        model_name="lynx_risk_engine",
        model_version="2.0.0",
        model_status="model_backed" if risk["available_signals"] else "unavailable",
        is_synthetic=False,
        evidence=[*not_checked(link=url_res, email=email_res, behavior=beh_res), *all_evidence],
        indicators=list(dict.fromkeys(all_indicators)),
        explanation=risk["explanation"],
        recommendations=list(dict.fromkeys(all_recs)) or ["Review evidence and corroborate signals."],
        signal_breakdown=risk["available_signals"],
        limitations=list(dict.fromkeys(all_lims)),
        raw_result={
            "risk_engine": risk,
            "url": url_res,
            "email": email_res,
            "behavior": beh_res,
            "link_results": links,
            "threat_intelligence": intel_res,
        },
    )
    all_links = sorted([*([url_res] if url_res else []), *links], key=lambda r: -(r["risk_score"] or 0.0))
    entities, targets = link_entities(all_links), link_targets(all_links, message_is_suspicious=(email_score or 0) >= 50)
    sender = (payload.email_sender or "").strip().lower()
    if "@" in sender:
        entities.append(sender)
        targets.append(("email", sender, email_score or 0.0, False))
    if payload.behavior_event:
        entities += [payload.behavior_event.actor_id, payload.behavior_event.source_ip or ""]
        # Only staff can submit activity logs as real events; here they inform the score and the story.
    story = pick_story(url=all_links[0] if all_links else None, email=email_res, behavior=beh_res)
    complete(db, analysis, current_user, story, entities, targets)
    record_audit_log(
        db, "ai.analyze_combined", user=current_user, resource_type="analysis", resource_id=analysis.id,
        request=request, details={"signals": list(risk["available_signals"].keys()), "severity": final_severity},
    )
    return _serialize_analysis(analysis)


def _save_log_check(db: Session, user: User, request: Request, name: str, size: int, log: dict) -> dict:
    """Store the result for a file that was recognised as a security log."""
    require_result(log, log)
    score, source = log["risk_score"], log["top_source"]
    analysis = Analysis(
        user_id=user.id, analysis_type="log", input_summary=f"Uploaded file: {name} ({size} bytes)", target_value=name,
        classification=log["main_finding"] if score >= 50 else "no_attack_found", risk_score=score, severity=score_to_severity(score),
        confidence=None, confidence_type="share_of_rows_flagged", model_name=f"log_detector:{log['format']}", model_version=log["model_version"],
        model_status="model_backed", is_synthetic=False, evidence=log["evidence"], indicators=[source] if source and score >= 50 else [],
        explanation=f"{log['format_label']}: {log['rows_flagged']:,} of {log['rows_checked']:,} rows were flagged. The score compares that with the number of mistakes this check normally makes.",
        recommendations=[], signal_breakdown={}, limitations=log["limitations"], raw_result={"log": log},
    )
    # Whoever runs the network decides about an address, so it is only ever suggested.
    complete(db, analysis, user, log_story(log), [source] if source else [], [("ip", source, score, False)] if source else [])
    record_audit_log(
        db, "ai.analyze_log", user=user, resource_type="analysis", resource_id=analysis.id, request=request,
        details={"format": log["format"], "rows": log["rows_checked"], "size": size},
    )
    return _serialize_analysis(analysis)


@router.post("/analyze-file")
async def analyze_file(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    limit_mb = max(settings.max_upload_size_mb, settings.max_log_upload_size_mb)
    raw_bytes = await file.read(limit_mb * 1024 * 1024 + 1)  # one byte over is enough to reject it without reading it all
    mgr = get_model_manager()
    mgr.ensure_loaded()
    try:
        name, _, text = read_safe_text(file.filename or "upload.txt", raw_bytes, limit_mb)
        log = await run_in_threadpool(mgr.log_detector.check, text)
        if log is not None:
            return _save_log_check(db, current_user, request, name, len(raw_bytes), log)
        extracted = extract_safe_text_and_indicators(file.filename or "upload.txt", raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    email_res = mgr.email_detector.predict(
        subject=f"File: {extracted['filename']}",
        body=extracted["full_text"],
        urls=extracted["extracted_urls"],
    )

    url_results = scan_links(db, extracted["extracted_urls"])
    risk = compute_combined_risk(
        url_score=url_results[0]["risk_score"] if url_results else None,
        email_score=email_res.get("risk_score"),
    )
    require_result(risk, email_res)
    final_score, final_severity = risk["risk_score"], risk["severity"]

    analysis = Analysis(
        user_id=current_user.id,
        analysis_type="file",
        input_summary=f"Uploaded file: {extracted['filename']} ({extracted['size_bytes']} bytes)",
        target_value=extracted["filename"],
        classification=risk["classification"],
        risk_score=final_score,
        severity=final_severity,
        confidence=round(final_score / 100.0, 4) if risk["risk_score"] is not None else None,
        confidence_type="weighted_signal_score",
        model_name="lynx_file_extractor+ai",
        model_version="2.0.0",
        model_status="model_backed" if risk["available_signals"] else "unavailable",
        is_synthetic=False,
        evidence=[*not_checked(text=email_res), *link_evidence(url_results), *email_res.get("evidence", [])],
        indicators=list(dict.fromkeys(extracted["extracted_urls"][:5] + extracted["extracted_ips"][:5] + email_res.get("indicators", []))),
        explanation=(
            f"Safely extracted plain text and {len(extracted['extracted_urls'])} URL(s), "
            f"{len(extracted['extracted_emails'])} email(s), {len(extracted['extracted_ips'])} IP(s). "
            f"File was NEVER executed. {risk['explanation']}"
        ),
        recommendations=email_res.get("recommendations", []),
        signal_breakdown=risk["available_signals"],
        limitations=["Only plain-text extraction is performed; files are never executed or rendered."] + email_res.get("limitations", [])[:2],
        raw_result={
            "file_meta": {k: v for k, v in extracted.items() if k != "full_text"},
            "email_analysis": email_res,
            "url_analyses": url_results,
            "risk_engine": risk,
        },
    )
    complete(
        db, analysis, current_user, pick_story(url=url_results[0] if url_results else None, email=email_res),
        link_entities(url_results), link_targets(url_results, message_is_suspicious=(email_res["risk_score"] or 0) >= 50),
    )
    record_audit_log(
        db, "ai.analyze_file", user=current_user, resource_type="analysis", resource_id=analysis.id,
        request=request, details={"ext": extracted["extension"], "size": extracted["size_bytes"]},
    )
    return _serialize_analysis(analysis)


@router.get("/models")
def list_models(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    mgr = get_model_manager()
    health = mgr.get_health()
    rows = db.query(ModelRegistry).all()
    items = []
    for r in rows:
        live = health["models"].get(r.model_name, {})
        items.append({
            "id": r.id,
            "model_name": r.model_name,
            "display_name": r.display_name,
            "model_type": r.model_type,
            "version": live.get("version", r.version),
            "status": live.get("status", r.status),
            "loaded": live.get("loaded", False),
            "dataset_name": r.dataset_name,
            "artifact_path": live.get("artifact_path", r.artifact_path),
            "load_error": live.get("load_error"),
        })
    return {"items": items, "overall_status": health["overall_status"]}


@router.get("/models/health")
def models_health(current_user: User = Depends(get_current_user)):
    return get_model_manager().get_health()


@router.get("/models/metrics")
def models_metrics(current_user: User = Depends(get_current_user)):
    return get_model_manager().get_metrics()
