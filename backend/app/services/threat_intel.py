"""Optional SSRF-protected threat intelligence integrations (URLhaus, PhishTank, VirusTotal).

Rules enforced:
- Never invents threat intelligence results.
- Clearly reports `unavailable` or `not_configured` when disabled or API keys are missing.
- Requires explicit authorization before sending user indicators to external services.
- Protects against SSRF by validating target indicators & rejecting private/reserved IPs.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.ssrf import is_ip_restricted, is_valid_ip_literal, normalize_url, validate_safe_external_url
from app.models.entities import ThreatIndicator


def get_source_statuses() -> list[dict[str, Any]]:
    settings = get_settings()
    enabled = settings.enable_external_intelligence
    return [
        {
            "source": "urlhaus",
            "display_name": "URLhaus (abuse.ch)",
            "website": "https://urlhaus.abuse.ch/",
            "enabled": enabled,
            "api_key_configured": bool(settings.urlhaus_auth_key),
            "status": "available" if enabled else "disabled_by_config",
            "notes": (
                "Enabled for authorized URL/domain reputation lookups."
                if enabled
                else "Set ENABLE_EXTERNAL_INTELLIGENCE=true in backend/.env to allow outbound lookups."
            ),
        },
        {
            "source": "phishtank",
            "display_name": "PhishTank",
            "website": "https://phishtank.org/",
            "enabled": enabled and bool(settings.phishtank_api_key),
            "api_key_configured": bool(settings.phishtank_api_key),
            "status": (
                "available"
                if (enabled and settings.phishtank_api_key)
                else ("not_configured" if not settings.phishtank_api_key else "disabled_by_config")
            ),
            "notes": (
                "Configured for authorized phishing URL verification."
                if (enabled and settings.phishtank_api_key)
                else "Requires PHISHTANK_API_KEY and ENABLE_EXTERNAL_INTELLIGENCE=true."
            ),
        },
        {
            "source": "virustotal",
            "display_name": "VirusTotal",
            "website": "https://www.virustotal.com/",
            "enabled": enabled and bool(settings.virustotal_api_key),
            "api_key_configured": bool(settings.virustotal_api_key),
            "status": (
                "available"
                if (enabled and settings.virustotal_api_key)
                else ("not_configured" if not settings.virustotal_api_key else "disabled_by_config")
            ),
            "notes": (
                "Configured for authorized URL/domain/IP reputation checks."
                if (enabled and settings.virustotal_api_key)
                else "Requires VIRUSTOTAL_API_KEY and ENABLE_EXTERNAL_INTELLIGENCE=true."
            ),
        },
    ]


def _validate_indicator(indicator_type: str, value: str) -> str:
    cleaned = value.strip()
    if indicator_type == "url":
        return validate_safe_external_url(cleaned, resolve_dns=False)
    if indicator_type == "ip":
        if not is_valid_ip_literal(cleaned):
            raise ValueError(f"Invalid IP address: {cleaned}")
        if is_ip_restricted(cleaned):
            raise ValueError(f"Private, loopback, or reserved IP address blocked: {cleaned}")
        return cleaned
    if indicator_type == "domain":
        norm = normalize_url(f"https://{cleaned}")
        host = (urlparse(norm).hostname or "").lower().strip(".")
        if not host or host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
            raise ValueError(f"Internal/reserved domain blocked: {cleaned}")
        if is_valid_ip_literal(host) and is_ip_restricted(host):
            raise ValueError(f"Restricted IP blocked: {host}")
        return host
    raise ValueError(f"Unsupported indicator type: {indicator_type}")


async def _query_urlhaus(indicator_type: str, value: str) -> dict[str, Any]:
    settings = get_settings()
    if not settings.enable_external_intelligence:
        return {
            "source": "urlhaus",
            "status": "disabled_by_config",
            "reputation": "unknown",
            "message": "External intelligence lookups are disabled (ENABLE_EXTERNAL_INTELLIGENCE=false).",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
    if indicator_type not in ("url", "domain"):
        return {
            "source": "urlhaus",
            "status": "unsupported_type",
            "reputation": "unknown",
            "message": "URLhaus lookup supports url and domain indicators.",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }

    headers = {"User-Agent": "LYNX-AI-Defensive-SOC/1.0"}
    if settings.urlhaus_auth_key:
        headers["Auth-Key"] = settings.urlhaus_auth_key

    endpoint = (
        "https://urlhaus-api.abuse.ch/v1/url/"
        if indicator_type == "url"
        else "https://urlhaus-api.abuse.ch/v1/host/"
    )
    payload = {"url": value} if indicator_type == "url" else {"host": value}
    try:
        async with httpx.AsyncClient(timeout=settings.external_intel_timeout_seconds, follow_redirects=False) as client:
            resp = await client.post(endpoint, data=payload, headers=headers)
            if resp.status_code == 401:
                return {
                    "source": "urlhaus",
                    "status": "not_configured",
                    "reputation": "unknown",
                    "message": "URLhaus API requires an Auth-Key (set URLHAUS_AUTH_KEY in backend/.env).",
                    "retrieved_at": datetime.now(timezone.utc).isoformat(),
                }
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return {
            "source": "urlhaus",
            "status": "unavailable",
            "reputation": "unknown",
            "message": f"URLhaus lookup failed or unreachable: {exc}",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }

    qstatus = data.get("query_status", "")
    if qstatus == "ok":
        return {
            "source": "urlhaus",
            "status": "ok",
            "reputation": "malicious",
            "score": 90.0,
            "first_seen": data.get("date_added") or data.get("firstseen"),
            "last_seen": data.get("last_online"),
            "reference": data.get("urlhaus_reference"),
            "tags": data.get("tags") or [],
            "message": f"Listed in URLhaus ({data.get('threat', 'malware_distribution')}).",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
    return {
        "source": "urlhaus",
        "status": "no_match",
        "reputation": "unknown",
        "message": f"No active match in URLhaus (query_status={qstatus}). Absence does not guarantee safety.",
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }


async def _query_virustotal(indicator_type: str, value: str) -> dict[str, Any]:
    settings = get_settings()
    if not settings.enable_external_intelligence or not settings.virustotal_api_key:
        return {
            "source": "virustotal",
            "status": "not_configured" if not settings.virustotal_api_key else "disabled_by_config",
            "reputation": "unknown",
            "message": "VirusTotal API key not configured or external lookups disabled.",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }

    if indicator_type == "url":
        url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif indicator_type == "domain":
        endpoint = f"https://www.virustotal.com/api/v3/domains/{value}"
    else:
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"

    headers = {"x-apikey": settings.virustotal_api_key, "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=settings.external_intel_timeout_seconds, follow_redirects=False) as client:
            resp = await client.get(endpoint, headers=headers)
            if resp.status_code == 404:
                return {
                    "source": "virustotal",
                    "status": "no_match",
                    "reputation": "unknown",
                    "message": "No existing VirusTotal report found (LYNX AI does not submit private URLs for scanning automatically).",
                    "retrieved_at": datetime.now(timezone.utc).isoformat(),
                }
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return {
            "source": "virustotal",
            "status": "unavailable",
            "reputation": "unknown",
            "message": f"VirusTotal lookup failed: {exc}",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }

    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) if stats else 0
    rep = "malicious" if malicious >= 2 else ("suspicious" if (malicious == 1 or suspicious >= 2) else "benign")
    score = round(min(100.0, ((malicious * 1.0 + suspicious * 0.5) / max(1, total)) * 400.0), 2) if total else None
    return {
        "source": "virustotal",
        "status": "ok",
        "reputation": rep,
        "score": score,
        "analysis_stats": stats,
        "message": f"VirusTotal vendors: {malicious} malicious, {suspicious} suspicious out of {total}.",
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }


async def _query_phishtank(indicator_type: str, value: str) -> dict[str, Any]:
    settings = get_settings()
    if not settings.enable_external_intelligence or not settings.phishtank_api_key:
        return {
            "source": "phishtank",
            "status": "not_configured" if not settings.phishtank_api_key else "disabled_by_config",
            "reputation": "unknown",
            "message": "PhishTank API key not configured or external lookups disabled.",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
    if indicator_type != "url":
        return {
            "source": "phishtank",
            "status": "unsupported_type",
            "reputation": "unknown",
            "message": "PhishTank supports URL lookups only.",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
    try:
        async with httpx.AsyncClient(timeout=settings.external_intel_timeout_seconds, follow_redirects=False) as client:
            resp = await client.post(
                "https://checkurl.phishtank.com/checkurl/",
                data={"url": value, "format": "json", "app_key": settings.phishtank_api_key},
                headers={"User-Agent": "phishtank/lynx-ai-defensive-soc"},
            )
            resp.raise_for_status()
            res = resp.json().get("results", {})
    except Exception as exc:
        return {
            "source": "phishtank",
            "status": "unavailable",
            "reputation": "unknown",
            "message": f"PhishTank lookup failed: {exc}",
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }

    in_db = bool(res.get("in_database"))
    verified = bool(res.get("verified"))
    valid = bool(res.get("valid"))
    rep = "malicious" if (in_db and verified and valid) else ("suspicious" if in_db else "unknown")
    return {
        "source": "phishtank",
        "status": "ok" if in_db else "no_match",
        "reputation": rep,
        "score": 95.0 if rep == "malicious" else (60.0 if rep == "suspicious" else None),
        "reference": res.get("phish_detail_page"),
        "message": (
            f"Found in PhishTank (verified={verified}, valid={valid})."
            if in_db
            else "Not listed in PhishTank database."
        ),
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }


async def lookup_indicator(
    db: Session,
    indicator_type: str,
    value: str,
    authorize_external: bool = False,
) -> dict[str, Any]:
    """Lookup an indicator in local LYNX DB and optionally authorized external providers."""
    safe_value = _validate_indicator(indicator_type, value)
    now = datetime.now(timezone.utc)

    # Check stored local observations first
    local_matches = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.indicator_type == indicator_type,
            ThreatIndicator.indicator_value.ilike(f"%{safe_value}%"),
        )
        .limit(20)
        .all()
    )
    local_records = [
        {
            "id": ind.id,
            "indicator_type": ind.indicator_type,
            "indicator_value": ind.indicator_value,
            "reputation": ind.reputation,
            "severity": ind.severity,
            "confidence": ind.confidence,
            "source": ind.source,
            "tags": ind.tags or [],
            "is_synthetic": ind.is_synthetic,
            "first_seen_at": ind.first_seen_at.isoformat() if ind.first_seen_at else None,
            "last_seen_at": ind.last_seen_at.isoformat() if ind.last_seen_at else None,
            "retrieved_at": ind.retrieved_at.isoformat() if ind.retrieved_at else None,
        }
        for ind in local_matches
    ]

    external_results: list[dict[str, Any]] = []
    settings = get_settings()
    if authorize_external and settings.enable_external_intelligence:
        external_results.append(await _query_urlhaus(indicator_type, safe_value))
        external_results.append(await _query_phishtank(indicator_type, safe_value))
        external_results.append(await _query_virustotal(indicator_type, safe_value))

        # Persist ONLY genuine ok external results
        for ext in external_results:
            if ext.get("status") == "ok" and ext.get("reputation") in ("malicious", "suspicious", "benign"):
                existing = (
                    db.query(ThreatIndicator)
                    .filter(
                        ThreatIndicator.indicator_type == indicator_type,
                        ThreatIndicator.indicator_value == safe_value,
                        ThreatIndicator.source == ext["source"],
                    )
                    .first()
                )
                sev = "critical" if ext["reputation"] == "malicious" else ("high" if ext["reputation"] == "suspicious" else "low")
                if existing is None:
                    db.add(
                        ThreatIndicator(
                            indicator_type=indicator_type,
                            indicator_value=safe_value,
                            reputation=ext["reputation"],
                            severity=sev,
                            confidence=(ext.get("score") / 100.0) if isinstance(ext.get("score"), (int, float)) else None,
                            source=ext["source"],
                            source_reference=ext.get("reference"),
                            tags=ext.get("tags") or [],
                            indicator_metadata={"message": ext.get("message")},
                            is_synthetic=False,
                            retrieved_at=now,
                            last_seen_at=now,
                        )
                    )
                else:
                    existing.reputation = ext["reputation"]
                    existing.severity = sev
                    existing.retrieved_at = now
                    existing.last_seen_at = now
        db.commit()
    else:
        reason = (
            "External lookup was not authorized in this request (checkbox disabled)."
            if not authorize_external
            else "External intelligence is disabled in server configuration (ENABLE_EXTERNAL_INTELLIGENCE=false)."
        )
        for src in ("urlhaus", "phishtank", "virustotal"):
            external_results.append({
                "source": src,
                "status": "not_queried",
                "reputation": "unknown",
                "message": reason,
                "retrieved_at": now.isoformat(),
            })

    # Compute numeric intel score strictly from real matched external scores (never fabricate!)
    scores = [
        float(ext["score"])
        for ext in external_results
        if ext.get("status") == "ok" and isinstance(ext.get("score"), (int, float))
    ]
    intel_score = round(max(scores), 2) if scores else None

    return {
        "indicator_type": indicator_type,
        "value": safe_value,
        "intel_score": intel_score,
        "local_observations": local_records,
        "external_results": external_results,
        "retrieved_at": now.isoformat(),
        "privacy_notice": (
            "LYNX AI blocks private/reserved IPs and never transmits indicators externally "
            "without both ENABLE_EXTERNAL_INTELLIGENCE=true and explicit per-request authorization."
        ),
    }
