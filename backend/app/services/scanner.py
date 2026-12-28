"""Shared scan steps: check links, link related findings, and hand results to the defense engine."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Query, Session

from app.ai.model_manager import get_model_manager
from app.ai.url_detector.domains import is_trusted_host
from app.models.entities import Analysis, Incident, User
from app.services.defense import find_block, is_staff, respond

MAX_LINKS = 10


def visible_analyses(db: Session, user: User) -> Query:
    """Staff see everything. Viewers see their own scans plus demo records, not other people's mail."""
    q = db.query(Analysis)
    return q if is_staff(user) else q.filter((Analysis.user_id == user.id) | Analysis.is_synthetic.is_(True))


def visible_incidents(db: Session, user: User) -> Query:
    q = db.query(Incident)
    return q if is_staff(user) else q.filter((Incident.created_by_user_id == user.id) | Incident.is_synthetic.is_(True))


def require_result(risk: dict[str, Any], *results: dict[str, Any] | None) -> None:
    """A model that did not run must never look like a clean result."""
    if risk["risk_score"] is None:
        names = ", ".join(r.get("model_name", "model") for r in results if r) or "detector"
        raise HTTPException(
            status_code=503,
            detail=f"Not checked: {names} is not available. This is not a clean result. See Settings for the model error.",
        )


def not_checked(**results: dict[str, Any] | None) -> list[dict[str, str]]:
    """Evidence rows for parts of a scan whose model did not run."""
    return [
        {"feature": f"{name}_not_checked", "weight": "high",
         "observation": f"The {name} part was NOT checked because its model is unavailable. The score covers the rest only."}
        for name, r in results.items() if r and r.get("model_status") == "unavailable"
    ]


def scan_url(db: Session, url: str) -> dict[str, Any]:
    """Score one link and apply this organisation's own blocklist. Raises ValueError for a bad URL."""
    res = get_model_manager().url_detector.predict(url)
    block = find_block(db, res["normalized_url"])
    res["on_blocklist"] = block is not None
    if block is not None:
        res["risk_score"] = max(res["risk_score"] or 0.0, 95.0)
        res["prediction"], res["confidence"] = "phishing", 0.95
        res["evidence"] = [
            {"feature": "on_blocklist", "weight": "high",
             "observation": f"'{block.target_value}' is on your blocklist ({block.reason})."},
            *res["evidence"],
        ]
    return res


def scan_links(db: Session, urls: list[str]) -> list[dict[str, Any]]:
    """Score every link in a message, most dangerous first."""
    results = []
    for url in list(dict.fromkeys(urls))[:MAX_LINKS]:
        try:
            results.append(scan_url(db, url))
        except ValueError:
            continue
    return sorted(results, key=lambda r: -(r["risk_score"] or 0.0))


def link_evidence(links: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows = []
    for r in links:
        if (r["risk_score"] or 0) >= 25:
            why = "; ".join(e["observation"] for e in r["evidence"][:2])
            rows.append({
                "feature": "link_in_message", "weight": "high" if r["risk_score"] >= 50 else "medium",
                "observation": f"{r['defanged_url']} scored {r['risk_score']:.0f}/100. {why}",
            })
    return rows[:4]


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def link_entities(links: list[dict[str, Any]]) -> list[str]:
    """Hosts worth connecting between findings; everybody links to google.com, so skip those."""
    return [h for r in links if (h := host_of(r["normalized_url"])) and not is_trusted_host(h)]


def link_targets(links: list[dict[str, Any]], message_is_suspicious: bool = False) -> list[tuple[str, str, float, bool]]:
    """Block candidates. The last value says whether something besides the URL model agrees."""
    from app.services.defense import targets_for_url

    out = []
    for r in links:
        rules_agree = any(x["weight"] == "high" for x in r.get("policy", {}).get("reasons", []))
        for kind, value, score in targets_for_url(r["normalized_url"], r["risk_score"] or 0.0):
            out.append((kind, value, score, rules_agree or message_is_suspicious))
    return out


def find_related(db: Session, user: User, analysis: Analysis, entities: list[str]) -> list[dict[str, Any]]:
    """Earlier findings that share a website, sender, account or IP address with this one."""
    wanted = set(entities)
    if not wanted:
        return []
    related = []
    recent = visible_analyses(db, user).filter(Analysis.id != analysis.id).order_by(Analysis.created_at.desc()).limit(500)
    for other in recent:
        shared = wanted & set((other.raw_result or {}).get("entities", []))
        if shared:
            related.append({
                "id": other.id, "analysis_type": other.analysis_type, "input_summary": other.input_summary,
                "severity": other.severity, "risk_score": other.risk_score, "shared": sorted(shared),
                "created_at": other.created_at.isoformat(),
            })
        if len(related) >= 10:
            break
    return related


def complete(
    db: Session, analysis: Analysis, user: User, story: dict[str, Any] | None,
    entities: list[str], targets: list[tuple[str, str, float, bool]],
) -> None:
    """Add the attack story, related findings and defense response, then save."""
    db.add(analysis)
    db.flush()
    entities = list(dict.fromkeys(e.strip().lower() for e in entities if e))
    if story and analysis.risk_score >= 50:
        analysis.recommendations = list(dict.fromkeys([*story["actions"], *analysis.recommendations]))[:8]
    analysis.raw_result = {
        **analysis.raw_result,
        "entities": entities,
        "attack_story": story,
        "related": find_related(db, user, analysis, entities),
        "defense": respond(db, analysis, user, story, targets),
    }
    db.commit()
    db.refresh(analysis)
