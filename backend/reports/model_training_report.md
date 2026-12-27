# LYNX AI — Model Training & Evaluation Report

- **Generated:** 2026-12-26T18:03:54.023953+00:00
- **Python:** `3.14.7` | **PyTorch:** `2.14.1+cu126`
- **Hardware:** NVIDIA GeForce RTX 3050 6GB Laptop GPU (CUDA: `True`)

> **Integrity Notice:** All metrics below are exact outputs produced during this training run. No accuracy figures are fabricated. Synthetic benchmark evaluations are explicitly labeled.

## Summary

| Model | Status | Loaded | Inference Verified | Dataset | Test F1 | Test ROC-AUC |
|---|---|---|---|---|---|---|
| `url_detector` | **trained** | `True` | `True` | UCI PhiUSIIL Phishing URL Dataset (ID 967) | 0.7971 | 0.8754 |
| `email_detector` | **trained** | `True` | `True` | drorrabin/phishing_emails-data | 0.9977 | 1.0000 |
| `anomaly_detector` | **trained** | `True` | `True` | Synthetic Authorized Activity Baseline (LYNX AI) *(synthetic)* | 0.9238 | 1.0000 |

## XGBoost Phishing URL Detector

- **Status:** `trained`
- **Artifact Path:** `C:\Users\jeffr\OneDrive\Desktop\lynx ai cyber threat\backend\app\ai\url_detector\model\url_detector.joblib`
- **Dataset Source:** https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip
- **Dataset License:** CC BY 4.0 (UCI Machine Learning Repository — PhiUSIIL Phishing URL Dataset, ID 967)
- **Clean Rows Used:** 235370
- **Splits:** `{'train': 164759, 'val': 35305, 'test': 35306}`
- **Class Distribution:** `{'legitimate_0': 134850, 'phishing_1': 100520}`
- **Label Mapping Verification:** Verified PhiUSIIL raw label mapping: raw 1=legitimate (HTTPS=1.000), raw 0=phishing (HTTPS=0.486). Inverted to LYNX standard: 1=phishing, 0=legitimate.
- **Training Config:** `{"n_estimators": 450, "max_depth": 8, "learning_rate": 0.05, "subsample": 0.85, "colsample_bytree": 0.8, "best_iteration": 442, "tree_method": "hist", "eval_metric": "logloss", "random_state": 42}`
- **Test Metrics:** Accuracy=`0.847788`, Precision=`0.92539`, Recall=`0.700027`, F1=`0.797085`, ROC-AUC=`0.87541`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[19377, 851], [4523, 10555]]`
- **Dataset Bias Mitigation:** Primary model uses debiased www-stripped canonical host features (removing is_https, has_www_prefix, slash_count, and path_length) after auditing PhiUSIIL collection bias (legit: 100% https://www., 0% path slashes). Earlier un-debiased run scored 0.9980 F1 on PhiUSIIL test but falsely flagged https://docs.python.org/... as 99.99% phishing.
- **Known Limitations:**
  - UCI PhiUSIIL collection-bias audit: legitimate rows are 100.0% HTTPS, 100.0% www., and 0.0% contain path slashes. Removing those shortcut features lowers synthetic in-dataset F1 from 0.9980 to ~0.79 while dramatically improving real-world URL generalization.
  - Canonical host-only classification ignores malicious query/path lures on legitimate hosting platforms; combine with analyst lexical evidence and threat intelligence.
  - Raw XGBoost probability outputs are uncalibrated model scores, not guaranteed real-world likelihoods.
- **Reproduce:** `python -m app.ai.url_detector.train`

## DistilBERT Phishing Email Detector

- **Status:** `trained`
- **Artifact Path:** `C:\Users\jeffr\OneDrive\Desktop\lynx ai cyber threat\backend\app\ai\email_detector\model`
- **Dataset Source:** https://huggingface.co/datasets/drorrabin/phishing_emails-data
- **Dataset License:** See Hugging Face dataset card (drorrabin/phishing_emails-data)
- **Clean Rows Used:** 16000
- **Splits:** `{'train': 11200, 'val': 2400, 'test': 2400}`
- **Class Distribution:** `{'legitimate_0': 8792, 'phishing_1': 7208}`
- **Label Mapping Verification:** String labels mapped: {'phishing email': 1, 'safe email': 0}
- **Training Config:** `{"epochs": 2, "batch_size": 16, "gradient_accumulation_steps": 2, "effective_batch_size": 32, "learning_rate": 2e-05, "max_length": 256, "fp16": true, "random_state": 42}`
- **Test Metrics:** Accuracy=`0.997917`, Precision=`0.997227`, Recall=`0.99815`, F1=`0.997688`, ROC-AUC=`0.999977`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[1316, 3], [2, 1079]]`
- **Known Limitations:**
  - Urgent or security-related language in legitimate emails can trigger false positives; combine NLP scores with URL and sender signals.
  - Inputs longer than 256 tokens are truncated during classification.
  - Model probabilities are raw softmax outputs and not guaranteed calibrated across all organizational email corpora.
  - Stratified sample of 16,000 unique emails used for resource-aware fine-tuning.
- **Reproduce:** `python -m app.ai.email_detector.train`

## Isolation Forest Behavioral Anomaly Detector

- **Status:** `trained`
- **Artifact Path:** `C:\Users\jeffr\OneDrive\Desktop\lynx ai cyber threat\backend\app\ai\anomaly_detector\model\anomaly_detector.joblib`
- **Dataset Source:** Synthetic generator inside app/ai/anomaly_detector/train.py
- **Dataset License:** MIT / Project-generated synthetic data (no real user logs)
- **Clean Rows Used:** 4000
- **Splits:** `{'train_baseline': 4000, 'val_synthetic': 720, 'test_synthetic': 1000}`
- **Class Distribution:** `{'train_normal_baseline': 4000, 'test_normal_0': 800, 'test_synthetic_anomaly_1': 200}`
- **Training Config:** `{"n_estimators": 250, "max_samples": "auto", "contamination": 0.03, "random_state": 42}`
- **Test Metrics:** Accuracy=`0.967`, Precision=`0.858369`, Recall=`1.0`, F1=`0.923788`, ROC-AUC=`1.0`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[767, 33], [0, 200]]`
- **Known Limitations:**
  - Evaluation metrics are measured against SYNTHETIC labeled anomaly scenarios, not real enterprise breach telemetry.
  - In production, re-train on authorized organization-specific baseline logs.
  - An anomaly represents a statistical deviation from baseline, NOT proof of a cyberattack.
- **Reproduce:** `python -m app.ai.anomaly_detector.train`
