"""Evaluate saved Isolation Forest anomaly detector artifact."""

from __future__ import annotations

import json
from pathlib import Path

from app.ai.anomaly_detector.predict import AnomalyDetectorService

REPORTS_DIR = Path(__file__).resolve().parents[3] / "reports"


def evaluate_saved_anomaly_model() -> dict:
    report_path = REPORTS_DIR / "anomaly_detector_report.json"
    svc = AnomalyDetectorService()
    loaded = svc.load()

    samples = [
        {"failed_login_count": 0, "hour_of_day": 11.0, "session_duration_minutes": 35, "access_frequency_per_hour": 14, "unique_resources_accessed": 4, "bytes_transferred_mb": 3.5},
        {"failed_login_count": 18, "hour_of_day": 2.5, "session_duration_minutes": 2, "access_frequency_per_hour": 95, "unique_resources_accessed": 2, "bytes_transferred_mb": 0.4},
    ]
    smoke = [
        {"sample": "normal_office" if i == 0 else "auth_burst", "prediction": r["prediction"], "anomaly_score": r["anomaly_score"]}
        for i, s in enumerate(samples)
        for r in [svc.predict(s)]
    ]
    data = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    return {
        "model_loaded": loaded,
        "load_error": svc.load_error,
        "test_metrics": data.get("test_metrics"),
        "smoke_tests": smoke,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_saved_anomaly_model(), indent=2))
