"""Rebuild combined model_training_report.{json,md} from individual saved model reports."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ai.anomaly_detector.evaluate import evaluate_saved_anomaly_model
from app.ai.email_detector.evaluate import evaluate_saved_email_model
from app.ai.log_detector.evaluate import evaluate_saved_log_model
from app.ai.train_all import _check_hardware, _render_markdown
from app.ai.url_detector.evaluate import evaluate_saved_url_model

REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    hw = _check_hardware()
    evaluators = {
        "url_detector": evaluate_saved_url_model,
        "email_detector": evaluate_saved_email_model,
        "anomaly_detector": evaluate_saved_anomaly_model,
        "log_detector": evaluate_saved_log_model,
    }
    models = {}
    for key, ev_fn in evaluators.items():
        rp = REPORTS_DIR / f"{key}_report.json"
        rep = json.loads(rp.read_text(encoding="utf-8")) if rp.exists() else {
            "model_name": key,
            "display_name": key,
            "status": "not_started",
        }
        ev = ev_fn()
        rep["model_loaded"] = bool(ev.get("model_loaded"))
        rep["inference_verified"] = bool(
            ev.get("model_loaded")
            and all(s.get("prediction") != "model_unavailable" for s in ev.get("smoke_tests", []))
        )
        rep["smoke_tests"] = ev.get("smoke_tests", [])
        if ev.get("load_error"):
            rep["load_error"] = ev["load_error"]
        models[key] = rep

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hardware": hw,
        "models": models,
    }
    (REPORTS_DIR / "model_training_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (REPORTS_DIR / "model_training_report.md").write_text(_render_markdown(summary), encoding="utf-8")
    print(json.dumps({
        k: {
            "status": v.get("status"),
            "loaded": v.get("model_loaded"),
            "verified": v.get("inference_verified"),
            "test_metrics": v.get("test_metrics"),
            "smoke_tests": v.get("smoke_tests"),
        }
        for k, v in models.items()
    }, indent=2))


if __name__ == "__main__":
    main()
