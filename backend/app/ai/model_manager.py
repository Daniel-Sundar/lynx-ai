"""Unified AI Model Manager — loads trained model artifacts once and serves inference."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.ai.anomaly_detector.predict import AnomalyDetectorService
from app.ai.email_detector.predict import EmailDetectorService
from app.ai.log_detector.predict import LogDetectorService
from app.ai.url_detector.predict import URLDetectorService
from app.core.config import get_settings

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = BACKEND_ROOT / "reports"


class AIModelManager:
    def __init__(self) -> None:
        settings = get_settings()
        base = Path(settings.model_dir)
        self.enabled = settings.enable_ai_models
        self.url_detector = URLDetectorService(base / "url_detector" / "model" / "url_detector.joblib")
        self.email_detector = EmailDetectorService(base / "email_detector" / "model")
        self.anomaly_detector = AnomalyDetectorService(
            base / "anomaly_detector" / "model" / "anomaly_detector.joblib"
        )
        self.log_detector = LogDetectorService(base / "log_detector" / "model")
        self._initialized = False
        self.last_loaded_at: str | None = None

    def load_all(self) -> dict[str, bool]:
        if not self.enabled:
            self._initialized = True
            self.last_loaded_at = datetime.now(timezone.utc).isoformat()
            return {"url_detector": False, "email_detector": False, "anomaly_detector": False, "log_detector": False}

        results = {
            "url_detector": self.url_detector.load(),
            "email_detector": self.email_detector.load(),
            "anomaly_detector": self.anomaly_detector.load(),
            "log_detector": self.log_detector.load(),
        }
        self._initialized = True
        self.last_loaded_at = datetime.now(timezone.utc).isoformat()
        return results

    def ensure_loaded(self) -> None:
        if not self._initialized:
            self.load_all()

    def _read_report(self, name: str) -> dict[str, Any]:
        p = REPORTS_DIR / f"{name}_report.json"
        if not p.exists():
            return {}
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def get_health(self) -> dict[str, Any]:
        self.ensure_loaded()
        models = {
            "url_detector": {
                "display_name": "XGBoost Phishing URL Detector",
                "model_type": "xgboost_classifier",
                "loaded": self.url_detector.loaded,
                "status": "loaded" if self.url_detector.loaded else "unavailable",
                "version": self.url_detector.model_version,
                "artifact_path": str(self.url_detector.artifact_path),
                "load_error": self.url_detector.load_error,
                "dataset": "UCI PhiUSIIL, Cisco Umbrella and two Kaggle link collections",
            },
            "email_detector": {
                "display_name": "DistilBERT Phishing Email Detector",
                "model_type": "distilbert_sequence_classifier",
                "loaded": self.email_detector.loaded,
                "status": "loaded" if self.email_detector.loaded else "unavailable",
                "version": self.email_detector.model_version,
                "artifact_path": str(self.email_detector.model_dir),
                "load_error": self.email_detector.load_error,
                "device": str(self.email_detector.device) if self.email_detector.loaded else "unloaded",
                "dataset": "Nazario, Nigerian Fraud, SpamAssassin, Enron, Ling, CEAS-08, Kaggle 300k collection + synthetic modern templates",
            },
            "anomaly_detector": {
                "display_name": "Isolation Forest Behavioral Detector",
                "model_type": "isolation_forest",
                "loaded": self.anomaly_detector.loaded,
                "status": "loaded" if self.anomaly_detector.loaded else "unavailable",
                "version": self.anomaly_detector.model_version,
                "artifact_path": str(self.anomaly_detector.artifact_path),
                "load_error": self.anomaly_detector.load_error,
                "dataset": "Synthetic Authorized Activity Baseline",
            },
            "log_detector": {
                "display_name": "Log and File Checkers",
                "model_type": "xgboost_isolation_forest_logistic_regression",
                "loaded": self.log_detector.loaded,
                "status": "loaded" if self.log_detector.loaded else "unavailable",
                "version": self.log_detector.model_version,
                "artifact_path": str(self.log_detector.model_dir),
                "load_error": self.log_detector.load_error,
                "dataset": "CIC-IDS2017/2018, CIC-IoT2023, UNSW-NB15, NSL-KDD, CIC-MalMem-2022, Drebin, BETH, SQL injection and XSS sets",
            },
        }
        loaded_count = sum(1 for m in models.values() if m["loaded"])
        overall = "healthy" if loaded_count == len(models) else ("degraded" if loaded_count > 0 else "unavailable")
        return {
            "overall_status": overall,
            "ai_enabled": self.enabled,
            "loaded_count": loaded_count,
            "total_models": len(models),
            "last_loaded_at": self.last_loaded_at,
            "models": models,
        }

    def get_metrics(self) -> dict[str, Any]:
        self.ensure_loaded()
        summary_path = REPORTS_DIR / "model_training_report.json"
        combined = {}
        if summary_path.exists():
            try:
                combined = json.loads(summary_path.read_text(encoding="utf-8"))
            except Exception:
                combined = {}

        per_model = {}
        for name in ("url_detector", "email_detector", "anomaly_detector"):
            rep = self._read_report(name)
            per_model[name] = {
                "status": rep.get("status", "not_trained"),
                "dataset_name": rep.get("dataset_name"),
                "is_synthetic_benchmark": rep.get("is_synthetic_benchmark", False),
                "splits": rep.get("splits"),
                "version": rep.get("model_version"),
                "test_metrics": rep.get("test_metrics"),
                "validation_metrics": rep.get("validation_metrics"),
                "ablation_without_is_https": rep.get("ablation_without_is_https"),
                "top_features": rep.get("top_features"),
                "hardware": rep.get("hardware"),
                "known_limitations": rep.get("known_limitations", []),
                "trained_at": rep.get("trained_at"),
            }
        logs = self._read_report("log_detector")
        for fmt, rep in logs.get("formats", {}).items():
            per_model[f"log_detector:{fmt}"] = {
                "status": "trained", "dataset_name": rep["dataset"], "is_synthetic_benchmark": False, "splits": rep["splits"], "version": logs.get("model_version"),
                "test_metrics": rep["test_metrics"], "known_limitations": rep["known_limitations"], "trained_at": logs.get("trained_at"),
            }
        return {
            "generated_at": combined.get("generated_at"),
            "models": per_model,
        }


_manager_instance: AIModelManager | None = None


def get_model_manager() -> AIModelManager:
    global _manager_instance
    if _manager_instance is None:
        _manager_instance = AIModelManager()
    return _manager_instance
