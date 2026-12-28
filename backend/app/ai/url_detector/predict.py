"""Inference service for the trained XGBoost Phishing URL Detector."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import xgboost as xgb

from app.ai.url_detector.features import (
    FEATURE_NAMES,
    extract_canonical_host_features,
    extract_human_evidence,
    extract_url_features,
    features_to_vector,
)
from app.ai.url_detector.policy import apply_url_policy
from app.core.ssrf import defang_url, normalize_url

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "model" / "url_detector.joblib"


class URLDetectorService:
    def __init__(self, artifact_path: Path = DEFAULT_ARTIFACT_PATH) -> None:
        self.artifact_path = artifact_path
        self.model = None
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.model_version = "unavailable"
        self.metadata: dict[str, Any] = {}
        self.loaded = False
        self.load_error: str | None = None

    def load(self) -> bool:
        if not self.artifact_path.exists():
            self.loaded = False
            self.load_error = f"Artifact not found at {self.artifact_path}"
            return False
        try:
            bundle = joblib.load(self.artifact_path)
            if isinstance(bundle, dict) and "model" in bundle:
                self.model = bundle["model"]
                self.feature_names = list(bundle.get("feature_names", FEATURE_NAMES))
                self.model_version = str(bundle.get("model_version", "1.0.0"))
                self.metadata = {
                    k: v for k, v in bundle.items() if k not in ("model",)
                }
            else:
                self.model = bundle
                self.model_version = "1.0.0"
            self.loaded = True
            self.load_error = None
            return True
        except Exception as exc:
            self.loaded = False
            self.load_error = f"Failed to load URL detector artifact: {exc}"
            return False

    def _top_tree_shap_contributions(self, vector: np.ndarray, top_k: int = 8) -> list[dict[str, Any]]:
        """Compute exact per-prediction TreeSHAP contributions natively via XGBoost."""
        if self.model is None:
            return []
        try:
            booster = self.model.get_booster()
            dmatrix = xgb.DMatrix(vector, feature_names=self.feature_names)
            contribs = booster.predict(dmatrix, pred_contribs=True)[0]
            # Last entry is bias term
            feat_contribs = contribs[:-1]
            rows = []
            for idx, (fname, shap_val) in enumerate(zip(self.feature_names, feat_contribs)):
                rows.append({
                    "feature": fname,
                    "value": round(float(vector[0, idx]), 4),
                    "contribution": round(float(shap_val), 4),
                    "direction": "increases_risk" if shap_val > 0 else "decreases_risk",
                })
            rows.sort(key=lambda r: abs(r["contribution"]), reverse=True)
            return rows[:top_k]
        except Exception:
            return []

    def predict(self, raw_url: str) -> dict[str, Any]:
        normalized = normalize_url(raw_url)
        display_feats = extract_url_features(normalized, already_normalized=False)
        model_feats = extract_canonical_host_features(normalized, already_normalized=False)
        human_evidence = extract_human_evidence(display_feats, normalized)
        now_iso = datetime.now(timezone.utc).isoformat()

        if not self.loaded or self.model is None:
            return {
                "model_name": "url_detector",
                "model_version": "unavailable",
                "model_status": "unavailable",
                "normalized_url": normalized,
                "defanged_url": defang_url(normalized),
                "prediction": "model_unavailable",
                "confidence": None,
                "confidence_type": "unavailable",
                "risk_score": None,
                "features": display_feats,
                "feature_contributions": [],
                "evidence": human_evidence,
                "recommendations": [
                    "Train the XGBoost URL detector (python -m app.ai.url_detector.train) to enable ML classification.",
                    "Do not open suspicious URLs directly without verification.",
                ],
                "limitations": [
                    self.load_error or "URL detector model artifact is not loaded.",
                    "Lexical indicators alone are provided without ML probability scoring.",
                ],
                "timestamp": now_iso,
            }

        vec = np.asarray([features_to_vector(model_feats, self.feature_names)], dtype=np.float32)
        phishing_prob = float(self.model.predict_proba(vec)[0, 1])
        policy = apply_url_policy(normalized, phishing_prob * 100.0)
        risk_score = policy["score"]
        is_phishing = risk_score >= 50.0
        human_evidence = policy["reasons"] + human_evidence
        contributions = self._top_tree_shap_contributions(vec, top_k=8)

        recommendations = (
            [
                "Do not visit this URL or enter credentials.",
                "Report and block the domain in DNS/secure web gateway if confirmed unauthorized.",
                "Check email logs and proxy telemetry for any users who accessed this indicator.",
            ]
            if is_phishing
            else [
                "No strong phishing signs were found in this web address.",
                "Continue verifying sender context and certificate details before entering sensitive credentials.",
            ]
        )

        return {
            "model_name": "url_detector",
            "model_version": self.model_version,
            "model_status": "model_backed",
            "normalized_url": normalized,
            "defanged_url": defang_url(normalized),
            "prediction": "phishing" if is_phishing else "legitimate",
            "confidence": round((risk_score if is_phishing else 100.0 - risk_score) / 100.0, 4),
            "phishing_probability": round(phishing_prob, 4),
            "confidence_type": "uncalibrated_model_score_with_domain_rules",
            "policy": policy,
            "risk_score": risk_score,
            "features": display_feats,
            "model_features": model_feats,
            "feature_contributions": contributions,
            "evidence": human_evidence,
            "recommendations": recommendations,
            "limitations": [
                "Judges the web address only. A hacked but otherwise normal website can look safe.",
                "Never fetches the target webpage (SSRF-safe). Combine with path/keyword evidence and threat intelligence.",
                "The score combines the XGBoost model with the domain rules listed as evidence. It is not a real-world probability.",
            ],
            "timestamp": now_iso,
        }
