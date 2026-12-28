"""Email text cleaning, normalization, URL extraction, and interpretable cue detection."""

from __future__ import annotations

import hashlib
import html
import re
from typing import Any

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_WS_RE = re.compile(r"\s+")
_URL_RE = re.compile(r"https?://[^\s<>'\"()\]]+", re.IGNORECASE)
_EMAIL_ADDR_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bwithin \d+ (hours?|minutes?|days?)\b",
    r"\baction required\b", r"\bfinal notice\b", r"\bsuspended?\b",
    r"\bexpir(?:e|es|ed|ing|ation)\b", r"\baccount will be (?:closed|locked|deleted|disabled)\b",
    r"\bact now\b", r"\bdo not ignore\b", r"\btime[- ]sensitive\b",
]

CREDENTIAL_PATTERNS = [
    r"\bverify your (?:account|identity|password|login|email)\b",
    r"\breset your password\b", r"\bconfirm your (?:credentials|details|account|banking)\b",
    r"\bupdate your (?:payment|billing|password|account)\b",
    r"\blog ?in (?:here|now|below)\b", r"\bsign ?in to (?:avoid|confirm|unlock|keep)\b",
    r"\bssn\b|\bsocial security\b|\bcredit card\b|\bwire transfer\b|\bgift cards?\b",
]

IMPERSONATION_PATTERNS = [
    r"\bit (?:helpdesk|support|department|security team)\b",
    r"\baccount security\b", r"\bsecurity alert\b", r"\bbilling department\b",
    r"\bceo\b|\bcfo\b|\bhuman resources\b|\bpayroll\b",
    r"\bdear (?:customer|user|valued member|account holder|employee)\b",
]

SOCIAL_ENGINEERING_PATTERNS = [
    r"\bunauthorized (?:access|login|activity|transaction)\b",
    r"\bwe noticed (?:unusual|suspicious)\b",
    r"\bclick (?:the link )?below\b",
    r"\bcongratulations\b|\byou (?:won|have been selected)\b",
    r"\bkeep this confidential\b|\bsecrecy\b",
]

FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "protonmail.com", "mail.com", "yandex.com", "icloud.com",
}


def clean_email_text(text: str, max_chars: int = 8000) -> str:
    """Sanitize raw email text without altering meaningful linguistic markers."""
    if not text:
        return ""
    cleaned = html.unescape(str(text))
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    # Strip excessive raw email headers if pasted verbatim
    cleaned = re.sub(r"^(Received|DKIM-Signature|ARC-[^\n]+|X-[^\n]+):.*$", "", cleaned, flags=re.MULTILINE)
    cleaned = _MULTI_WS_RE.sub(" ", cleaned).strip()
    return cleaned[:max_chars]


def combine_subject_and_body(subject: str = "", body: str = "") -> str:
    subj = clean_email_text(subject, max_chars=500)
    b = clean_email_text(body, max_chars=7500)
    if subj and b:
        return f"Subject: {subj}\n\n{b}"
    return subj or b


def model_text(subject: str = "", body: str = "") -> str:
    """Exact text given to the model, in training and in production.

    Links and addresses are masked: links are judged by the URL detector, and raw addresses let the
    model memorise who collected a corpus instead of what phishing sounds like.
    """
    text = combine_subject_and_body(subject, body)
    text = _URL_RE.sub("[link]", text)
    return _EMAIL_ADDR_RE.sub("[address]", text)


def text_fingerprint(text: str) -> str:
    """Stable normalized fingerprint for preventing duplicate leakage across train/val/test."""
    norm = re.sub(r"[^a-z0-9]", "", text.lower())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:24]


def extract_urls_from_text(text: str, limit: int = 20) -> list[str]:
    if not text:
        return []
    found = _URL_RE.findall(text)
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in found:
        u = raw.rstrip(".,;:!?\"')")
        if u.lower() not in seen:
            seen.add(u.lower())
            deduped.append(u)
        if len(deduped) >= limit:
            break
    return deduped


def _match_patterns(text: str, patterns: list[str]) -> list[str]:
    hits: list[str] = []
    for pat in patterns:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            hits.append(m.group(0))
    return hits


def analyze_email_indicators(
    subject: str,
    body: str,
    sender: str | None = None,
    explicit_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Extract interpretable social-engineering indicators.

    NOTE: Indicators alone do NOT prove an email is malicious; legitimate IT notices
    can also contain urgent language. They provide analyst-facing context alongside ML scoring.
    """
    combined = f"{subject or ''}\n{body or ''}"
    urgency_hits = _match_patterns(combined, URGENCY_PATTERNS)
    cred_hits = _match_patterns(combined, CREDENTIAL_PATTERNS)
    impersonation_hits = _match_patterns(combined, IMPERSONATION_PATTERNS)
    se_hits = _match_patterns(combined, SOCIAL_ENGINEERING_PATTERNS)

    urls = list(explicit_urls or [])
    for u in extract_urls_from_text(combined):
        if u not in urls:
            urls.append(u)

    suspicious_links = [
        u for u in urls
        if u.lower().startswith("http://")
        or re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", u)
        or any(k in u.lower() for k in ("verify", "login", "reset", "secure", "update", "auth"))
    ]

    sender_observations: list[str] = []
    if sender:
        s_clean = sender.strip().lower()
        email_match = _EMAIL_ADDR_RE.search(s_clean)
        addr = email_match.group(0) if email_match else s_clean
        if "@" in addr:
            domain = addr.split("@", 1)[1]
            if domain in FREEMAIL_DOMAINS and (impersonation_hits or cred_hits):
                sender_observations.append(
                    f"Sender uses free email domain '{domain}' while message references authority or account actions."
                )
            if domain.count("-") >= 2 or "xn--" in domain:
                sender_observations.append(f"Sender domain '{domain}' contains multiple hyphens or punycode.")

    evidence: list[dict[str, str]] = []
    if urgency_hits:
        evidence.append({
            "feature": "urgency_pressure_tactics",
            "observation": f"Urgency/pressure phrases detected: {', '.join(urgency_hits[:4])}.",
            "weight": "medium",
        })
    if cred_hits:
        evidence.append({
            "feature": "credential_theft_indicators",
            "observation": f"Account/credential request phrases detected: {', '.join(cred_hits[:4])}.",
            "weight": "high",
        })
    if impersonation_hits:
        evidence.append({
            "feature": "impersonation_indicators",
            "observation": f"Authority/generic greeting cues detected: {', '.join(impersonation_hits[:4])}.",
            "weight": "medium",
        })
    if se_hits:
        evidence.append({
            "feature": "social_engineering_patterns",
            "observation": f"Social engineering wording detected: {', '.join(se_hits[:4])}.",
            "weight": "medium",
        })
    if suspicious_links:
        evidence.append({
            "feature": "suspicious_embedded_links",
            "observation": f"{len(suspicious_links)} link(s) use HTTP, raw IP, or credential-action keywords.",
            "weight": "high",
        })
    for obs in sender_observations:
        evidence.append({"feature": "sender_anomaly", "observation": obs, "weight": "medium"})

    if not evidence:
        evidence.append({
            "feature": "linguistic_baseline",
            "observation": "No common urgency, impersonation, or credential-request phrasing cues matched.",
            "weight": "low",
        })

    indicators = []
    if urgency_hits:
        indicators.append("urgency-language")
    if cred_hits:
        indicators.append("credential-request")
    if impersonation_hits:
        indicators.append("impersonation-cues")
    if se_hits:
        indicators.append("social-engineering")
    if suspicious_links:
        indicators.append("suspicious-links")
    if sender_observations:
        indicators.append("sender-domain-anomaly")

    return {
        "evidence": evidence,
        "indicators": indicators,
        "extracted_urls": urls,
        "suspicious_links": suspicious_links,
        "urgency_hits": urgency_hits,
        "credential_hits": cred_hits,
        "impersonation_hits": impersonation_hits,
        "social_engineering_hits": se_hits,
        "sender_observations": sender_observations,
    }
