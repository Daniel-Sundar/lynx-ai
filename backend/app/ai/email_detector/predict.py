"""Inference service for the fine-tuned DistilBERT Phishing Email Detector."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from app.ai.email_detector.preprocess import analyze_email_indicators, combine_subject_and_body

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "model"


class EmailDetectorService:
    def __init__(self, model_dir: Path = DEFAULT_MODEL_DIR) -> None:
        self.model_dir = model_dir
        self.tokenizer = None
        self.model = None
        self.device = torch.device("cpu")
        self.max_length = 256
        self.model_version = "unavailable"
        self.metadata: dict[str, Any] = {}
        self.loaded = False
        self.load_error: str | None = None

    def load(self) -> bool:
        config_file = self.model_dir / "config.json"
        if not config_file.exists():
            self.loaded = False
            self.load_error = f"Model files not found in {self.model_dir}"
            return False
        try:
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            self.tokenizer = AutoTokenizer.from_pretrained(str(self.model_dir))
            self.model = AutoModelForSequenceClassification.from_pretrained(str(self.model_dir))
            self.model.to(self.device)
            self.model.eval()
            meta_file = self.model_dir / "training_meta.json"
            if meta_file.exists():
                self.metadata = json.loads(meta_file.read_text(encoding="utf-8"))
                self.model_version = str(self.metadata.get("model_version", "1.0.0"))
                self.max_length = int(self.metadata.get("max_length", 256))
            else:
                self.model_version = "1.0.0"
            self.loaded = True
            self.load_error = None
            return True
        except Exception as exc:
            self.loaded = False
            self.load_error = f"Failed to load DistilBERT email detector: {exc}"
            return False

    def predict(
        self,
        subject: str = "",
        body: str = "",
        sender: str | None = None,
        urls: list[str] | None = None,
    ) -> dict[str, Any]:
        combined = combine_subject_and_body(subject, body)
        cues = analyze_email_indicators(subject=subject, body=body, sender=sender, explicit_urls=urls)
        now_iso = datetime.now(timezone.utc).isoformat()

        if not self.loaded or self.model is None or self.tokenizer is None:
            return {
                "model_name": "email_detector",
                "model_version": "unavailable",
                "model_status": "unavailable",
                "prediction": "model_unavailable",
                "confidence": None,
                "phishing_probability": None,
                "confidence_type": "unavailable",
                "risk_score": None,
                "evidence": cues["evidence"],
                "indicators": cues["indicators"],
                "extracted_urls": cues["extracted_urls"],
                "suspicious_links": cues["suspicious_links"],
                "social_engineering_analysis": {
                    "urgency_hits": cues["urgency_hits"],
                    "credential_hits": cues["credential_hits"],
                    "impersonation_hits": cues["impersonation_hits"],
                    "social_engineering_hits": cues["social_engineering_hits"],
                    "sender_observations": cues["sender_observations"],
                },
                "recommendations": [
                    "Train DistilBERT (python -m app.ai.email_detector.train) to enable NLP classification.",
                    "Verify the sender independently before acting on urgent requests.",
                ],
                "limitations": [
                    self.load_error or "Email detector model artifact is not loaded.",
                    "Rule-based linguistic indicators alone cannot establish phishing intent.",
                ],
                "timestamp": now_iso,
            }

        encoded = self.tokenizer(
            combined,
            truncation=True,
            max_length=self.max_length,
            return_tensors="pt",
        )
        encoded = {k: v.to(self.device) for k, v in encoded.items()}

        with torch.no_grad():
            outputs = self.model(**encoded)
            probs = torch.softmax(outputs.logits, dim=-1)[0].detach().cpu().numpy()

        phishing_prob = float(probs[1])
        is_phishing = phishing_prob >= 0.5
        risk_score = round(phishing_prob * 100.0, 2)

        recommendations = (
            [
                "Do not click embedded links or open unexpected attachments.",
                "Verify the sender via a separate trusted communication channel.",
                "Report the message to SOC triage and quarantine matching emails if confirmed.",
            ]
            if is_phishing
            else [
                "No strong phishing pattern detected by the DistilBERT model.",
                "Still exercise caution if the email requests sensitive data or financial transfers.",
            ]
        )

        return {
            "model_name": "email_detector",
            "model_version": self.model_version,
            "model_status": "model_backed",
            "prediction": "phishing" if is_phishing else "legitimate",
            "confidence": round(phishing_prob if is_phishing else (1.0 - phishing_prob), 4),
            "phishing_probability": round(phishing_prob, 4),
            "confidence_type": "uncalibrated_softmax_probability",
            "risk_score": risk_score,
            "evidence": cues["evidence"],
            "indicators": cues["indicators"],
            "extracted_urls": cues["extracted_urls"],
            "suspicious_links": cues["suspicious_links"],
            "social_engineering_analysis": {
                "urgency_hits": cues["urgency_hits"],
                "credential_hits": cues["credential_hits"],
                "impersonation_hits": cues["impersonation_hits"],
                "social_engineering_hits": cues["social_engineering_hits"],
                "sender_observations": cues["sender_observations"],
            },
            "recommendations": recommendations,
            "limitations": [
                "NLP classification does not prove maliciousness; combine with URL and header verification.",
                "Urgent or formal security phrasing in legitimate messages can elevate model score.",
                "Softmax probability is uncalibrated; inputs beyond token limit are truncated.",
            ],
            "timestamp": now_iso,
        }
