"""Transparent rules applied after the URL model. Every change to a score is reported to the analyst."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from app.ai.url_detector.domains import (
    BRAND_OWNERS,
    brand_abuse,
    is_ip,
    is_shared_host,
    is_shortener,
    is_trusted_host,
    lure_words_in,
    registrable_domain,
)


WALLET_BRANDS = ("metamask", "coinbase", "binance", "trustwallet", "ledger", "trezor", "uniswap", "opensea", "phantom", "blockchain")


def _looks_generated(label: str) -> bool:
    """Long names full of digits, or without vowels, such as 'x7f3k9q2-81' or 'bnmkjhgf'."""
    text = label.replace("-", "")
    digits = sum(c.isdigit() for c in text)
    vowels = sum(c in "aeiouy" for c in text)
    return len(text) >= 8 and (digits / len(text) >= 0.3 or vowels / len(text) < 0.15)


def _redirects_elsewhere(parsed: Any, host: str) -> str | None:
    """Return a different host found in a query parameter (possible open redirect)."""
    for _, value in parse_qsl(parsed.query):
        if value.lower().startswith(("http://", "https://", "//")):
            target = (urlparse(value if "://" in value else f"https:{value}").hostname or "").lower()
            if target and registrable_domain(target) != registrable_domain(host) and not is_trusted_host(target):
                return target
    return None


def apply_url_policy(url: str, model_score: float) -> dict[str, Any]:
    """Adjust a 0-100 model score using domain ownership. Returns score, reasons and the trust category."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    page = unquote(f"{parsed.path}?{parsed.query}").lower()
    score, trust = model_score, "unknown"
    reasons: list[dict[str, str]] = []

    def floor(value: float, feature: str, text: str) -> None:
        nonlocal score
        score = max(score, value)
        reasons.append({"feature": feature, "observation": text, "weight": "high"})

    def cap(value: float, feature: str, text: str) -> None:
        nonlocal score
        score = min(score, value)
        reasons.append({"feature": feature, "observation": text, "weight": "low"})

    if is_trusted_host(host):
        trust = "trusted"
        cap(8.0, "known_domain", f"'{registrable_domain(host)}' is a well-known domain controlled by its owner.")
        if target := _redirects_elsewhere(parsed, host):
            floor(45.0, "possible_open_redirect", f"The link passes visitors on to a different site: {target}.")
    elif is_shared_host(host):
        trust = "shared_hosting"
        lures = lure_words_in(f"{host}{page}")
        label = host.split(".")[0]
        brands = [b for b in (*BRAND_OWNERS, *WALLET_BRANDS) if b in page or b in label]
        cap(45.0, "shared_hosting", f"Anyone can publish on '{host}', so the domain itself proves nothing about this page. Check it before signing in.")
        if brands and lures:
            floor(85.0, "brand_lure_on_shared_host", f"Uses '{brands[0]}' with '{lures[0]}' on a public hosting service.")
        elif any(b in label and len(b) >= 5 and f"{b}.github.io" != host for b in brands):
            floor(60.0, "brand_on_shared_host", f"Uses the name '{brands[0]}' on a public hosting service, not on that company's own site.")
        elif model_score >= 50 and _looks_generated(label):
            floor(55.0, "generated_name_on_shared_host", f"'{label}' looks machine-generated, which is common for throw-away pages.")
        elif lures:
            floor(55.0, "lure_on_shared_host", f"Uses the account-related word '{lures[0]}' on a public hosting service.")
    elif is_shortener(host):
        trust = "shortener"
        score = 45.0
        reasons.append({"feature": "url_shortener", "observation": "Shortened link: the real destination is hidden.", "weight": "medium"})
    elif host:
        if is_ip(host):
            floor(75.0, "raw_ip_address", "The link goes to a bare IP address instead of a named website.")
        if abuse := brand_abuse(host):
            brand, kind = abuse
            if kind == "lookalike":
                floor(90.0, "brand_lookalike", f"'{host}' imitates '{brand}' with a misspelling or swapped characters.")
            else:
                floor(80.0, "brand_not_owned", f"'{host}' contains '{brand}' but is not one of its known domains.")

    if parsed.username is not None:
        floor(80.0, "userinfo_trick", "Text before '@' can disguise the real destination.")

    return {"score": round(score, 2), "trust": trust, "reasons": reasons, "model_score": round(model_score, 2)}
