"""Inference service for the trained Isolation Forest Behavioral Anomaly Detector."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.ai.anomaly_detector.preprocess import (
    BEHAVIOR_FEATURE_NAMES,
    behavior_to_vector,
    extract_behavior_features,
)

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "model" / "anomaly_detector.joblib"


# One extreme value is enough to deserve attention, even if everything else looks normal.
# Isolation Forest averages over features, so on its own it misses e.g. a 5 GB daytime transfer.
EXTREME_FEATURES = ("failed_login_count", "bytes_transferred_mb", "access_frequency_per_hour", "unique_resources_accessed")
MIN_REFERENCE = {"failed_login_count": 3.0}


class AnomalyDetectorService:
    def __init__(self, artifact_path: Path = DEFAULT_ARTIFACT_PATH) -> None:
        self.artifact_path = artifact_path
        self.model = None
        self.scaler = None
        self.feature_names: list[str] = list(BEHAVIOR_FEATURE_NAMES)
        self.baseline_stats: dict[str, dict[str, float]] = {}
        self.score_ref: dict[str, float] = {}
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
            self.model = bundle["model"]
            self.scaler = bundle["scaler"]
            self.feature_names = list(bundle.get("feature_names", BEHAVIOR_FEATURE_NAMES))
            self.baseline_stats = bundle.get("baseline_stats", {})
            self.score_ref = bundle.get("score_reference", {})
            self.model_version = str(bundle.get("model_version", "1.0.0"))
            self.metadata = {k: v for k, v in bundle.items() if k not in ("model", "scaler")}
            self.loaded = True
            self.load_error = None
            return True
        except Exception as exc:
            self.loaded = False
            self.load_error = f"Failed to load anomaly detector artifact: {exc}"
            return False

    def _normalize_score(self, raw_decision: float) -> float:
        """Map IsolationForest decision_function score to 0-100 (higher = more anomalous)."""
        p95 = self.score_ref.get("p95", 0.16)
        # Anchor well-below-baseline scores near 85-100 and typical baseline near 0-25
        low_anchor = self.score_ref.get("min", -0.15) - 0.12
        denom = max(1e-4, p95 - low_anchor)
        norm = (p95 - raw_decision) / denom
        return round(float(np.clip(norm * 100.0, 0.0, 100.0)), 2)

    def _unusual_features(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        deviations: list[dict[str, Any]] = []
        for field, stats in self.baseline_stats.items():
            val = float(event.get(field, stats["mean"]))
            mean = stats["mean"]
            std = max(1e-3, stats["std"])
            # Handle circular hour distance carefully
            if field == "hour_of_day":
                diff = abs(val - mean)
                circ_diff = min(diff, 24.0 - diff)
                z = circ_diff / std
            else:
                z = (val - mean) / std
            if abs(z) >= 2.0:
                deviations.append({
                    "feature": field,
                    "value": round(val, 2),
                    "baseline_mean": round(mean, 2),
                    "baseline_p95": round(stats.get("p95", mean), 2),
                    "z_score": round(float(z), 2),
                    "direction": "above_baseline" if z > 0 else "below_baseline",
                })
        deviations.sort(key=lambda d: abs(d["z_score"]), reverse=True)
        return deviations

    def _extreme_value_score(self, event: dict[str, Any]) -> tuple[float, str | None]:
        """Score the most extreme single feature by how far it is above the normal maximum (p99)."""
        best: tuple[float, str | None] = (0.0, None)
        for field in EXTREME_FEATURES:
            stats = self.baseline_stats.get(field)
            if not stats:
                continue
            reference = max(MIN_REFERENCE.get(field, 1.0), stats.get("p99", stats["mean"]))
            ratio = float(event.get(field, 0.0)) / reference
            score = 90.0 if ratio >= 10 else 78.0 if ratio >= 5 else 60.0 if ratio >= 3 else 0.0
            if score > best[0]:
                best = (score, field)
        return best

    def predict(self, event: dict[str, Any]) -> dict[str, Any]:
        feats = extract_behavior_features(event)
        now_iso = datetime.now(timezone.utc).isoformat()

        if not self.loaded or self.model is None or self.scaler is None:
            return {
                "model_name": "anomaly_detector",
                "model_version": "unavailable",
                "model_status": "unavailable",
                "prediction": "model_unavailable",
                "is_anomaly": False,
                "anomaly_score": None,
                "risk_score": None,
                "raw_decision_score": None,
                "confidence": None,
                "confidence_type": "unavailable",
                "unusual_features": [],
                "evidence": [],
                "recommendations": [
                    "Train the Isolation Forest model (python -m app.ai.anomaly_detector.train).",
                ],
                "limitations": [
                    self.load_error or "Anomaly detector artifact is not loaded.",
                ],
                "timestamp": now_iso,
            }

        vec = np.asarray([behavior_to_vector(feats)], dtype=np.float32)
        vec_s = self.scaler.transform(vec)
        raw_pred = int(self.model.predict(vec_s)[0])
        raw_score = float(self.model.decision_function(vec_s)[0])
        is_anomaly = raw_pred == -1
        anomaly_score = self._normalize_score(raw_score)
        deviations = self._unusual_features(event)
        extreme_score, extreme_field = self._extreme_value_score(event)
        only_time_is_odd = bool(deviations) and all(d["feature"] == "hour_of_day" for d in deviations)
        if extreme_field:
            is_anomaly, anomaly_score = True, max(anomaly_score, extreme_score)
        elif only_time_is_odd:
            # Working late is not an attack by itself.
            is_anomaly, anomaly_score = False, min(anomaly_score, 40.0)

        evidence = [
            {
                "feature": d["feature"],
                "observation": f"Value {d['value']} vs baseline mean {d['baseline_mean']} (z={d['z_score']:+.2f}).",
                "weight": "high" if abs(d["z_score"]) >= 4.0 else "medium",
            }
            for d in deviations[:5]
        ]
        if not evidence:
            evidence.append({
                "feature": "baseline_alignment",
                "observation": "All observed numerical metrics fall close to baseline activity.",
                "weight": "low",
            })

        recommendations = (
            [
                "Verify whether this event matches an authorized maintenance window, batch job, or travel event.",
                "Inspect identity provider logs and MFA challenge history for the actor.",
                "Escalate to an incident only after correlating additional security evidence.",
            ]
            if is_anomaly
            else [
                "No significant behavioral deviation observed; continue routine authorized monitoring.",
            ]
        )

        return {
            "model_name": "anomaly_detector",
            "model_version": self.model_version,
            "model_status": "model_backed",
            "prediction": "anomalous" if is_anomaly else "normal",
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_score,
            "risk_score": anomaly_score,
            "raw_decision_score": round(raw_score, 6),
            "confidence": round(anomaly_score / 100.0, 4),
            "confidence_type": "baseline_deviation_percentile_score",
            "unusual_features": deviations,
            "evidence": evidence,
            "recommendations": recommendations,
            "limitations": [
                "An anomaly indicates statistical deviation from the synthetic training baseline, NOT proof of an attack.",
                "Production deployments should re-baseline on authorized organization-specific logs.",
            ],
            "timestamp": now_iso,
        }
