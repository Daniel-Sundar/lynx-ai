"""Evaluate saved DistilBERT email detector artifact and run smoke tests."""

from __future__ import annotations

import json
from pathlib import Path

from app.ai.email_detector.predict import EmailDetectorService

REPORTS_DIR = Path(__file__).resolve().parents[3] / "reports"


def evaluate_saved_email_model() -> dict:
    report_path = REPORTS_DIR / "email_detector_report.json"
    svc = EmailDetectorService()
    loaded = svc.load()
    samples = [
        ("Quarterly planning sync", "Hi team, please find the agenda attached for Thursday's sprint review."),
        ("URGENT: Verify your account now", "Your account will be suspended within 2 hours. Reset your password at http://198.51.100.9/login."),
    ]
    smoke = []
    for subj, body in samples:
        res = svc.predict(subject=subj, body=body)
        smoke.append({"subject": subj, "prediction": res["prediction"], "risk_score": res["risk_score"]})

    data = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    return {
        "model_loaded": loaded,
        "load_error": svc.load_error,
        "test_metrics": data.get("test_metrics"),
        "smoke_tests": smoke,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_saved_email_model(), indent=2))
