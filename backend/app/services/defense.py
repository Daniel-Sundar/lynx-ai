"""Autonomous defense: turns high-risk findings into reversible blocks and incidents.

What it really does: keeps a blocklist that LYNX AI checks on every scan and publishes as a feed
for DNS filters and firewalls (Pi-hole, AdGuard, pfSense...). It never changes other systems itself.

Safety rules:
- Well-known domains are never blocked. On shared hosting only the exact link is.
- Sender addresses can be forged and accounts belong to people, so those always need a person.
- A high score from the URL model alone only proposes a block; a rule or the message must agree.
- Scans by viewers can only propose blocks, so a new sign-up cannot poison the blocklist.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.ai.url_detector.domains import is_ip, is_shared_host, is_shortener, is_trusted_host
from app.core.security import utcnow
from app.core.ssrf import is_ip_restricted, normalize_url
from app.models.entities import Analysis, DefenseAction, Incident, IncidentNote, PlatformSetting, User

POLICY_KEY = "defense_policy"
DEFAULT_POLICY: dict[str, Any] = {"mode": "auto", "block_threshold": 85, "incident_threshold": 75}
STAFF_ROLES = ("admin", "analyst")


def is_staff(user: User) -> bool:
    return bool(user.role and user.role.name in STAFF_ROLES)


def get_policy(db: Session) -> dict[str, Any]:
    row = db.get(PlatformSetting, POLICY_KEY)
    return {**DEFAULT_POLICY, **(row.value if row else {})}


def set_policy(db: Session, changes: dict[str, Any]) -> dict[str, Any]:
    policy = {**get_policy(db), **changes}
    row = db.get(PlatformSetting, POLICY_KEY)
    if row is None:
        db.add(PlatformSetting(key=POLICY_KEY, value=policy))
    else:
        row.value = policy
    db.commit()
    return policy


def clean_target(target_type: str, value: str) -> str:
    """Validate and normalise a block target. Raises ValueError when it must not be blocked."""
    value = value.strip()
    if target_type in ("domain", "url"):
        url = normalize_url(value)
        host = urlparse(url).hostname or ""
        if is_ip(host):
            if target_type == "domain":
                raise ValueError("Use the IP type for an IP address.")
        elif "." not in host or not all(c.isalnum() or c in ".-_" for c in host):
            raise ValueError("Enter a full domain name such as example.com.")
        if is_trusted_host(host):
            raise ValueError(f"'{host}' is a protected well-known domain and cannot be blocked.")
        if target_type == "domain" and (is_shared_host(host) and host.count(".") < 2 or is_shortener(host)):
            raise ValueError(f"'{host}' is shared by many sites. Block the exact link instead.")
        return host if target_type == "domain" else url
    if target_type == "ip":
        address = str(ipaddress.ip_address(value))
        if is_ip_restricted(address):
            raise ValueError("Private, reserved and documentation IP addresses cannot be blocked.")
        return address
    if target_type == "email":
        if "@" not in value or any(c.isspace() for c in value):
            raise ValueError("Enter a valid email address.")
        return value.lower()
    if target_type == "account":
        return value
    raise ValueError(f"Unsupported target type: {target_type}")


def _active_blocks(db: Session):
    return db.query(DefenseAction).filter(DefenseAction.status == "active")


def find_block(db: Session, url: str) -> DefenseAction | None:
    """Return the active block covering this link: exact link, IP, domain or any parent domain."""
    host = (urlparse(url).hostname or "").lower().strip(".")
    labels = host.split(".")
    names = [host] if is_ip(host) else [".".join(labels[i:]) for i in range(len(labels) - 1)]
    return (
        _active_blocks(db)
        .filter(
            ((DefenseAction.target_type == "url") & (DefenseAction.target_value == url))
            | (DefenseAction.target_type.in_(("domain", "ip")) & DefenseAction.target_value.in_(names))
        )
        .first()
    )


def targets_for_url(url: str, score: float) -> list[tuple[str, str, float]]:
    host = (urlparse(url).hostname or "").lower().strip(".")
    if is_trusted_host(host):
        return []
    if is_ip(host):
        return [("ip", host, score)]
    if is_shared_host(host) or is_shortener(host):
        return [("url", url, score)]
    return [("domain", host, score)]


def _open_or_update_incident(db: Session, analysis: Analysis, story: dict[str, Any] | None, targets: list[str]) -> Incident:
    """Reuse a recent open incident about the same target so one campaign is one incident."""
    recent = (
        db.query(Incident)
        .filter(Incident.status.in_(("New", "Investigating")), Incident.created_at >= utcnow() - timedelta(days=7))
        .order_by(Incident.created_at.desc())
        .limit(200)
        .all()
    )
    for inc in recent:
        if targets and set(targets) & set(inc.related_indicators or []):
            db.add(IncidentNote(
                incident_id=inc.id, author_name="LYNX AI Defense", note_type="system",
                content=f"Seen again: {analysis.input_summary}.",
            ))
            inc.updated_at = utcnow()
            return inc
    title = story["title"] if story else "High-risk finding"
    inc = Incident(
        title=f"{title}: {analysis.input_summary.removeprefix('Subject: ')}"[:200],
        description=(f"{story['explanation']} {story['next_step']}" if story else analysis.explanation)[:5000],
        status="New", severity=analysis.severity, category=title[:64], source="LYNX AI Defense",
        related_analysis_id=analysis.id, created_by_user_id=analysis.user_id,
        related_indicators=targets, is_synthetic=analysis.is_synthetic,
    )
    db.add(inc)
    db.flush()
    db.add(IncidentNote(
        incident_id=inc.id, author_name="LYNX AI Defense", note_type="system",
        content="Opened automatically by LYNX AI.",
    ))
    return inc


def respond(
    db: Session, analysis: Analysis, user: User, story: dict[str, Any] | None,
    targets: list[tuple[str, str, float, bool]],
) -> dict[str, Any]:
    """Apply the defense policy to one saved analysis. The caller commits."""
    policy = get_policy(db)
    result: dict[str, Any] = {"mode": policy["mode"], "incident_id": None, "actions": []}
    if policy["mode"] == "off" or analysis.risk_score < 50 or analysis.is_synthetic:
        return result

    valid: list[tuple[str, str, float, bool]] = []
    for kind, value, score, corroborated in targets:
        try:
            valid.append((kind, clean_target(kind, value), score, corroborated))
        except ValueError:
            continue

    incident = None
    if analysis.risk_score >= policy["incident_threshold"] and is_staff(user):
        incident = _open_or_update_incident(db, analysis, story, [t[1] for t in valid])
        result["incident_id"] = incident.id

    for kind, value, score, corroborated in valid:
        if score < policy["block_threshold"]:
            continue
        existing = (
            db.query(DefenseAction)
            .filter(DefenseAction.target_type == kind, DefenseAction.target_value == value)
            .order_by(DefenseAction.created_at.desc())
            .first()
        )
        # A person's earlier "no" (dismissed or reverted) is respected; do not ask again.
        if existing is None:
            automatic = (
                policy["mode"] == "auto" and corroborated and kind in ("domain", "url", "ip") and is_staff(user)
            )
            existing = DefenseAction(
                target_type=kind, target_value=value, status="active" if automatic else "proposed", origin="auto",
                reason=(story["title"] if story else "High risk score"), risk_score=score,
                analysis_id=analysis.id, incident_id=incident.id if incident else None,
                decided_by="LYNX AI Defense" if automatic else None,
            )
            db.add(existing)
            db.flush()
        result["actions"].append(
            {"id": existing.id, "target_type": kind, "target_value": value, "status": existing.status}
        )
    return result


def feed_lines(db: Session, fmt: str) -> list[str]:
    """Active blocks for external tools. 'hosts' and 'domains' suit DNS filters, 'ips' firewalls."""
    kind = "ip" if fmt == "ips" else "domain"
    values = [v for (v,) in _active_blocks(db).filter(DefenseAction.target_type == kind).with_entities(DefenseAction.target_value)]
    return [f"0.0.0.0 {v}" if fmt == "hosts" else v for v in sorted(set(values))]
