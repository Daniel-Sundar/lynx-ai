"""Explainable Multi-Signal Risk Scoring Engine for LYNX AI.

Initial configurable formula:
    Risk = 0.35(URL) + 0.30(Email) + 0.20(Threat Intelligence) + 0.15(Behavior)
    ...but never below 85% of the strongest suspicious signal (score >= 50).

These weights are starting engineering defaults, NOT scientifically validated probabilities.
Missing/unavailable signals are NEVER treated as zero risk; weights are re-normalized across
only the signals that actually produced valid numeric scores.
"""

from __future__ import annotations

from typing import Any

from app.core.config import get_settings


# Composite risk never falls below this share of the strongest suspicious signal.
STRONGEST_SIGNAL_SHARE = 0.85


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "low"
    if score >= 75.0:
        return "critical"
    if score >= 50.0:
        return "high"
    if score >= 25.0:
        return "moderate"
    return "low"


def compute_combined_risk(
    url_score: float | None = None,
    email_score: float | None = None,
    threat_intel_score: float | None = None,
    behavior_score: float | None = None,
    weights_override: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Combine available 0-100 signal scores explicitly tracking missing signals."""
    base_weights = weights_override or get_settings().get_risk_weights()

    raw_signals: dict[str, float | None] = {
        "url": url_score,
        "email": email_score,
        "threat_intel": threat_intel_score,
        "behavior": behavior_score,
    }

    available: dict[str, float] = {}
    missing: list[str] = []
    for k, val in raw_signals.items():
        if val is None:
            missing.append(k)
        else:
            available[k] = round(max(0.0, min(100.0, float(val))), 2)

    if not available:
        return {
            "risk_score": None,
            "severity": "unknown",
            "classification": "insufficient_evidence",
            "evidence_strength": "none",
            "configured_weights": base_weights,
            "effective_weights": {},
            "available_signals": {},
            "missing_signals": missing,
            "explanation": (
                "No model-backed or intelligence signal scores were available to compute "
                "a composite risk score. Missing signals are never treated as zero risk."
            ),
        }

    total_weight = sum(base_weights.get(k, 0.0) for k in available)
    if total_weight <= 0:
        effective_weights = {k: round(1.0 / len(available), 4) for k in available}
    else:
        effective_weights = {
            k: round(base_weights.get(k, 0.0) / total_weight, 4) for k in available
        }

    composite = sum(available[k] * effective_weights[k] for k in available)
    composite = round(max(0.0, min(100.0, composite)), 2)
    # A strong warning must not be averaged away by a harmless-looking second signal.
    strongest = max(available, key=lambda k: available[k])
    dominance_floor = round(available[strongest] * STRONGEST_SIGNAL_SHARE, 2)
    floored = available[strongest] >= 50.0 and dominance_floor > composite
    if floored:
        composite = dominance_floor
    severity = score_to_severity(composite)

    # Evidence strength reflects signal coverage, SEPARATE from severity/risk
    if len(available) >= 3:
        evidence_strength = "strong"
    elif len(available) == 2:
        evidence_strength = "moderate"
    else:
        evidence_strength = "limited"

    classification = (
        "malicious_high_risk"
        if composite >= 75.0
        else ("suspicious" if composite >= 50.0 else ("elevated_caution" if composite >= 25.0 else "low_risk"))
    )

    parts = [
        f"{k}={available[k]:.1f} (w={effective_weights[k]:.2f})" for k in available
    ]
    missing_note = (
        f" Unavailable signals excluded (not scored as zero): {', '.join(missing)}."
        if missing
        else " All configured signals contributed."
    )
    explanation = (
        f"Composite risk score {composite:.1f}/100 ({severity.upper()}) computed via "
        f"re-normalized weighted signals: {'; '.join(parts)}. "
        + (f"Raised to {STRONGEST_SIGNAL_SHARE:.0%} of the strongest signal ({strongest}). " if floored else "")
        + f"Evidence coverage is {evidence_strength} ({len(available)}/4 signals).{missing_note}"
    )

    return {
        "risk_score": composite,
        "severity": severity,
        "classification": classification,
        "evidence_strength": evidence_strength,
        "configured_weights": base_weights,
        "effective_weights": effective_weights,
        "available_signals": available,
        "missing_signals": missing,
        "explanation": explanation,
    }
