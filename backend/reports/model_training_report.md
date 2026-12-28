# LYNX AI — Model Training & Evaluation Report

- **Generated:** 2026-12-27T16:53:22.177874+00:00
- **Python:** `3.13.18` | **PyTorch:** `2.16.0+cu132`
- **Hardware:** CPU (CUDA: `False`)

> **Integrity Notice:** All metrics below are exact outputs produced during this training run. No accuracy figures are fabricated. Synthetic benchmark evaluations are explicitly labeled.

## Summary

| Model | Status | Loaded | Inference Verified | Dataset | Test F1 | Test ROC-AUC |
|---|---|---|---|---|---|---|
| `url_detector` | **trained** | `True` | `True` | UCI PhiUSIIL (ID 967) + Cisco Umbrella Top 1M + two Kaggle link collections | 0.5922 | 0.8147 |
| `email_detector` | **trained** | `True` | `True` | Nazario, Nigerian Fraud, SpamAssassin, Enron, Ling, CEAS-08, Kaggle 300k collection + synthetic modern templates | 0.9661 | 0.9893 |
| `anomaly_detector` | **trained** | `True` | `True` | Synthetic Authorized Activity Baseline (LYNX AI) *(synthetic)* | 0.9238 | 1.0000 |
| `log_detector: nsl_kdd` | **trained** | `True` | `True` | NSL-KDD (official KDDTest+) | 0.8154 | 0.9674 |
| `log_detector: unsw_flow` | **trained** | `True` | `True` | UNSW-NB15 (official training and test files) | 0.9171 | 0.9772 |
| `log_detector: memory_scan` | **trained** | `True` | `True` | CIC-MalMem-2022 | 0.9998 | 1.0000 |
| `log_detector: android_app` | **trained** | `True` | `True` | Drebin-215 | 0.9336 | 0.9921 |
| `log_detector: host_log` | **trained** | `True` | `True` | BETH (real servers, attacked in 2021) | 0.9451 | 0.9371 |
| `log_detector: web` | **trained** | `True` | `True` | Two SQL injection collections, one XSS collection, ordinary web addresses | 0.9934 | 0.9990 |
| `log_detector: cic_flow` | **trained** | `True` | `True` | CIC-IDS2017 + corrected CIC-IDS2017 + CSE-CIC-IDS2018 | 0.9918 | 0.9996 |
| `log_detector: iot_flow` | **trained** | `True` | `True` | CIC-IoT2023 | 0.9744 | 0.9926 |

## XGBoost Phishing URL Detector

- **Status:** `trained`
- **Artifact Path:** `app/ai/url_detector/model/url_detector.joblib`
- **Dataset Source:** https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip
- **Dataset License:** PhiUSIIL: CC BY 4.0 (UCI, ID 967). Malicious URLs: CC0. Phishing Site URLs: Open Database License.
- **Clean Rows Used:** 482532
- **Splits:** `{'train': 341453, 'val': 69969, 'test': 71110}`
- **Class Distribution:** `{'legitimate_0': 328998, 'phishing_1': 153534}`
- **Label Mapping Verification:** Verified PhiUSIIL raw label mapping: raw 1=legitimate (HTTPS=1.000), raw 0=phishing (HTTPS=0.486). Inverted to LYNX standard: 1=phishing, 0=legitimate.
- **Training Config:** `{"n_estimators": 450, "max_depth": 8, "learning_rate": 0.05, "subsample": 0.85, "colsample_bytree": 0.8, "best_iteration": 278, "tree_method": "hist", "eval_metric": "logloss", "random_state": 42}`
- **Test Metrics:** Accuracy=`0.815103`, Precision=`0.953465`, Recall=`0.42951`, F1=`0.592234`, ROC-AUC=`0.814668`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[48414, 466], [12682, 9548]]`
- **On websites never seen in training** (share flagged):
  - model only: phishing caught 52.6%, false alarms homepages 0.4%, false alarms popular subdomains 2.0%, kaggle phishing caught 32.1%, kaggle false alarms 0.8%
  - model plus ownership policy: phishing caught 33.7%, false alarms homepages 0.4%, false alarms popular subdomains 1.8%, kaggle phishing caught 30.3%, kaggle false alarms 0.7%
  - at least a caution shown: phishing caught 61.3%, false alarms homepages 6.2%, false alarms popular subdomains 6.3%, kaggle phishing caught 45.9%, kaggle false alarms 4.2%
- **Known Limitations:**
  - About 30% of the phishing hosts in this dataset sit on free hosting (web.app, weebly...), where it has almost no legitimate examples. The model alone would condemn every such page, so the domain rules lower those to a caution unless there is other evidence. That costs recall and avoids flagging ordinary free websites.
  - Judges the hostname, not the page. A hacked but otherwise normal website looks normal to this model.
  - The false-alarm rate on popular subdomains uses the same source as the trusted list, so the 'model_plus_ownership_policy' figure for that row is optimistic; see 'model_only' for the raw rate.
  - Scores are uncalibrated and are not real-world probabilities.
- **Reproduce:** `python -m app.ai.url_detector.train`

## DistilBERT Phishing Email Detector

- **Status:** `trained`
- **Artifact Path:** `app/ai/email_detector/model`
- **Dataset Source:** https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/main
- **Dataset License:** Public research corpora; the compilation states no licence. Check before commercial use.
- **Clean Rows Used:** 13416
- **Splits:** `{'train': 11319, 'test': 2097}`
- **Class Distribution:** `{'legitimate_0': 6600, 'phishing_1': 4719}`
- **Training Config:** `{"epochs": 1, "batch_size": 16, "learning_rate": 3e-05, "max_length": 128, "frozen_layers": 2, "random_state": 42, "started_from": "version 2.0.0 of this model, not the plain base model"}`
- **Test Metrics:** Accuracy=`0.964235`, Precision=`0.976234`, Recall=`0.956132`, F1=`0.966079`, ROC-AUC=`0.989304`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `[[954, 26], [49, 1068]]`
- **By email source** (previous version in brackets):
  - CEAS_08, legitimate wrongly flagged: 5.0% of 140 (3.6%)
  - CEAS_08, malicious caught: 98.8% of 80 (96.2%)
  - Enron, legitimate wrongly flagged: 3.3% of 180 (3.3%)
  - Enron, malicious caught: 96.7% of 60 (90.0%)
  - Kaggle collection, legitimate wrongly flagged: 2.0% of 400 (38.2%)
  - Kaggle collection, malicious caught: 91.0% of 400 (96.0%)
  - Ling, legitimate wrongly flagged: 2.5% of 80 (2.5%)
  - Ling, malicious caught: 95.0% of 20 (90.0%)
  - Nazario, malicious caught: 98.3% of 417 (97.6%)
  - Nigerian_Fraud, malicious caught: 100.0% of 80 (100.0%)
  - SpamAssasin, legitimate wrongly flagged: 1.7% of 180 (1.7%)
  - SpamAssasin, malicious caught: 96.7% of 60 (95.0%)
- **Known Limitations:**
  - The cut-off was chosen on this same test data, so these figures are slightly optimistic.
  - Nazario training and test mail share one collector, which also makes that figure optimistic.
  - 'phishing' here also covers scam and junk mail, because most public corpora label them together.
  - Modern fraud types are represented mainly by synthetic templates, which are not part of the test figures.
  - Only the first 128 tokens are read. English only.
  - Scores are uncalibrated and are not real-world probabilities.
- **Reproduce:** `python -m app.ai.email_detector.train --init-from <folder with version 2.0.0> --epochs 1`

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

## Log and file checkers

- **Status:** `trained`

### nsl_kdd

- **Data:** NSL-KDD (official KDDTest+). Rows: `{'train': 107077, 'val': 18896, 'test': 22544}`
- **Test:** accuracy 0.8184, precision 0.9675, recall 0.7046, false alarms 3.13% of ordinary rows
- **Caught by type:** brute force 0% of 1,231, dos 87% of 7,460, intrusion 28% of 1,721, scan 84% of 2,421
- Traffic from 1998. Useful for coursework files in this format, not for today's networks.
- The official test file contains 17 attacks that are absent from training; many are missed.

### unsw_flow

- **Data:** UNSW-NB15 (official training and test files). Rows: `{'train': 149039, 'val': 26302, 'test': 73790}`
- **Test:** accuracy 0.9169, precision 0.95, recall 0.8865, false alarms 5.03% of ordinary rows
- **Caught by type:** dos 95% of 2,085, intrusion 98% of 27,423, malware 89% of 44, scan 58% of 8,711
- Laboratory traffic from 2015.
- The official test file is not like the training file, so false alarms are much higher there than in training.

### memory_scan

- **Data:** CIC-MalMem-2022. Rows: `{'train': 40789, 'val': 8884, 'test': 8389}`
- **Test:** accuracy 0.9998, precision 0.9995, recall 1.0, false alarms 0.05% of ordinary rows
- **Caught by type:** ransomware 100% of 1,435, spyware 100% of 1,595, trojan 100% of 1,359
- Needs a table made by VolMemLyzer from a memory dump; it does not read programs or dumps directly.
- All ordinary scans come from a small number of similar virtual machines, so results on real computers will be worse.
- The kind of malware shown is a rough guess.

### android_app

- **Data:** Drebin-215. Rows: `{'train': 5099, 'val': 1047, 'test': 1112}`
- **Test:** accuracy 0.9694, precision 0.956, recall 0.9122, false alarms 1.29% of ordinary rows
- **Caught by type:** malware 91% of 262
- Apps from 2010 to 2012; newer malware is not represented.
- Needs a table of app features; it does not open APK files.

### host_log

- **Data:** BETH (real servers, attacked in 2021). Rows: `{'train': 763144, 'val': 188967, 'test': 188967}`
- **Test:** accuracy 0.9102, precision 0.9706, recall 0.9209, false alarms 14.49% of ordinary rows
- **Caught by type:** unusual 92% of 158,432
- Flags activity that is unlike the training servers. Unusual is not the same as harmful.
- The test file contains one main attack, so the catch rate says little about other attacks.

### web

- **Data:** Two SQL injection collections, one XSS collection, ordinary web addresses. Rows: `{'train': 78310, 'val': 16518, 'test': 16359}`
- **Test:** accuracy 0.998, precision 0.9918, recall 0.995, false alarms 0.14% of ordinary rows
- **Caught by type:** sqli 99% of 1,324, xss 100% of 1,095
- Knows SQL injection and script injection only, not other attacks on websites.
- Shows that an attack was tried, not that it worked.

### cic_flow

- **Data:** CIC-IDS2017 + corrected CIC-IDS2017 + CSE-CIC-IDS2018. Rows: `{'train': 506088, 'val': 122523, 'test': 346601}`
- **Test:** accuracy 0.9975, precision 0.987, recall 0.9965, false alarms 0.23% of ordinary rows
- **Caught by type:** botnet 100% of 1,715, brute force 100% of 4,863, ddos 100% of 9,175, dos 100% of 11,506, intrusion 17% of 208, scan 100% of 24,871, web 99% of 348
- **On a network it never saw:** recall 0.6885, false alarms 2.02%; botnet 1%, brute force 42%, ddos 65%, dos 66%, intrusion 55%, scan 73%, web 97%
- Both networks are laboratory set-ups. On a network it has not seen, expect results closer to the 'trained on 2018, tested on 2017' figures than to the main test figures.

### iot_flow

- **Data:** CIC-IoT2023. Rows: `{'train': 409428, 'val': 85790, 'test': 285156}`
- **Test:** accuracy 0.9536, precision 0.9993, recall 0.9507, false alarms 0.81% of ordinary rows
- **Caught by type:** botnet 100% of 16,806, brute force 44% of 1,139, ddos 100% of 179,051, dos 100% of 41,318, scan 36% of 14,370, spoofing 80% of 10,282, web 35% of 1,661
- Recorded in one laboratory with 105 smart devices.
- Attacks that look like ordinary browsing (web attacks, password guessing, spoofing) are caught far less often than floods.
