"""Check that the saved log models load and tell an attack from ordinary requests."""

from __future__ import annotations

import json

from app.ai.log_detector.predict import LogDetectorService

_LINE = '192.0.2.{n} - - [01/Jan/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 200 512'
SAMPLES = {
    "ordinary_requests": "\n".join(_LINE.format(n=i, path=p) for i, p in enumerate(["/", "/index.html", "/products?id=4", "/login"] * 5)),
    "database_attack": "\n".join(_LINE.format(n=9, path="/products?id=1'+UNION+SELECT+username,password+FROM+users--") for _ in range(12)),
}


def evaluate_saved_log_model() -> dict:
    svc = LogDetectorService()
    loaded = svc.load()
    results = {name: svc.check(text) for name, text in SAMPLES.items()} if loaded else {}
    return {
        "model_loaded": loaded, "load_error": svc.load_error,
        "smoke_tests": [{"sample": n, "prediction": r["main_finding"] or "no_attack_found", "risk_score": r["risk_score"]} for n, r in results.items()],
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_saved_log_model(), indent=2))
