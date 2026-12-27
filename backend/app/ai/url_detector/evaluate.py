"""Evaluate a saved XGBoost URL detector artifact and print metrics/SHAP summary."""

from __future__ import annotations

import json
from pathlib import Path

from app.ai.url_detector.predict import URLDetectorService

REPORTS_DIR = Path(__file__).resolve().parents[3] / "reports"


def evaluate_saved_url_model() -> dict:
    report_path = REPORTS_DIR / "url_detector_report.json"
    svc = URLDetectorService()
    loaded = svc.load()

    smoke_samples = [
        "https://github.com/fastapi/fastapi",
        "https://www.wikipedia.org/wiki/Cybersecurity",
        "http://198.51.100.42/secure-login/verify-account.php",
        "http://paypal-verify-account.top/login",
    ]
    smoke_results = [
        {"url": u, "prediction": r["prediction"], "risk_score": r["risk_score"]}
        for u in smoke_samples
        for r in [svc.predict(u)]
    ]

    report_data = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    return {
        "model_loaded": loaded,
        "load_error": svc.load_error,
        "test_metrics": report_data.get("test_metrics"),
        "smoke_tests": smoke_results,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_saved_url_model(), indent=2))
