"""Train the Isolation Forest Behavioral Anomaly Detector on synthetic baseline activity.

NOTE: Because no enterprise-specific private logs are supplied in a public hackathon
environment, this pipeline generates a documented, reproducible SYNTHETIC authorized
baseline dataset for training and a separate labeled SYNTHETIC holdout test set
for evaluation. Results on synthetic data are explicitly labeled as synthetic.

Command:
    python -m app.ai.anomaly_detector.train
"""

from __future__ import annotations

import argparse
import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler

from app.ai.anomaly_detector.preprocess import (
    BEHAVIOR_FEATURE_NAMES,
    behavior_to_vector,
    extract_behavior_features,
)

BACKEND_ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = BACKEND_ROOT / "datasets" / "anomaly"
MODEL_DIR = Path(__file__).resolve().parent / "model"
REPORTS_DIR = BACKEND_ROOT / "reports"


def generate_synthetic_normal(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate realistic normal weekday office/SOC user & routine service events."""
    hours = np.clip(rng.normal(loc=13.0, scale=2.7, size=n), 6.0, 21.0)
    failed = rng.poisson(lam=0.35, size=n)
    duration = np.clip(rng.lognormal(mean=3.5, sigma=0.5, size=n), 5.0, 120.0)
    freq = np.clip(rng.gamma(shape=3.5, scale=4.0, size=n), 1.0, 42.0)
    uniq = np.clip(rng.poisson(lam=4.5, size=n) + 1, 1, 14)
    mb = np.clip(rng.lognormal(mean=1.4, sigma=0.8, size=n), 0.1, 35.0)
    return pd.DataFrame({
        "failed_login_count": failed,
        "hour_of_day": np.round(hours, 2),
        "session_duration_minutes": np.round(duration, 2),
        "access_frequency_per_hour": np.round(freq, 2),
        "unique_resources_accessed": uniq,
        "bytes_transferred_mb": np.round(mb, 2),
        "label": 0,
        "pattern": "normal_baseline",
    })


def generate_synthetic_anomalies(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate four distinct synthetic anomaly scenarios (label=1)."""
    per_type = max(1, n // 4)
    rows = []

    # 1. Credential stuffing / brute-force burst
    for _ in range(per_type):
        rows.append({
            "failed_login_count": int(rng.integers(8, 35)),
            "hour_of_day": round(float(rng.choice([1.0, 2.0, 3.0, 4.0, 23.0]) + rng.uniform(-0.5, 0.5)) % 24, 2),
            "session_duration_minutes": round(float(rng.uniform(0.5, 5.0)), 2),
            "access_frequency_per_hour": round(float(rng.uniform(55.0, 160.0)), 2),
            "unique_resources_accessed": int(rng.integers(1, 3)),
            "bytes_transferred_mb": round(float(rng.uniform(0.1, 2.0)), 2),
            "label": 1,
            "pattern": "auth_failure_burst",
        })

    # 2. Off-hours bulk data transfer
    for _ in range(per_type):
        rows.append({
            "failed_login_count": int(rng.integers(0, 4)),
            "hour_of_day": round(float(rng.uniform(0.5, 4.5)), 2),
            "session_duration_minutes": round(float(rng.uniform(90.0, 260.0)), 2),
            "access_frequency_per_hour": round(float(rng.uniform(60.0, 150.0)), 2),
            "unique_resources_accessed": int(rng.integers(15, 45)),
            "bytes_transferred_mb": round(float(rng.uniform(120.0, 650.0)), 2),
            "label": 1,
            "pattern": "bulk_off_hours_transfer",
        })

    # 3. Broad resource enumeration spike
    for _ in range(per_type):
        rows.append({
            "failed_login_count": int(rng.integers(2, 10)),
            "hour_of_day": round(float(rng.uniform(0.0, 24.0)), 2),
            "session_duration_minutes": round(float(rng.uniform(4.0, 20.0)), 2),
            "access_frequency_per_hour": round(float(rng.uniform(75.0, 200.0)), 2),
            "unique_resources_accessed": int(rng.integers(22, 60)),
            "bytes_transferred_mb": round(float(rng.uniform(5.0, 40.0)), 2),
            "label": 1,
            "pattern": "resource_enumeration_spike",
        })

    # 4. Extended anomalous session with elevated failures
    rem = n - len(rows)
    for _ in range(rem):
        rows.append({
            "failed_login_count": int(rng.integers(5, 18)),
            "hour_of_day": round(float(rng.choice([0.5, 2.5, 4.0, 22.8]) + rng.uniform(-0.3, 0.3)) % 24, 2),
            "session_duration_minutes": round(float(rng.uniform(150.0, 360.0)), 2),
            "access_frequency_per_hour": round(float(rng.uniform(45.0, 110.0)), 2),
            "unique_resources_accessed": int(rng.integers(12, 30)),
            "bytes_transferred_mb": round(float(rng.uniform(60.0, 220.0)), 2),
            "label": 1,
            "pattern": "extended_off_hours_session",
        })

    return pd.DataFrame(rows)


def _extract_matrix(df: pd.DataFrame) -> np.ndarray:
    rows = [behavior_to_vector(extract_behavior_features(rec)) for rec in df.to_dict(orient="records")]
    return np.asarray(rows, dtype=np.float32)


def _save_confusion_matrix_plot(cm: list[list[int]], out_path: Path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import seaborn as sns

        fig, ax = plt.subplots(figsize=(5, 4), dpi=150)
        sns.heatmap(
            np.array(cm),
            annot=True,
            fmt="d",
            cmap="Greens",
            xticklabels=["Pred Normal (0)", "Pred Anomaly (1)"],
            yticklabels=["True Normal (0)", "True Anomaly (1)"],
            ax=ax,
        )
        ax.set_title("LYNX AI — Anomaly Detector (Isolation Forest)\nSynthetic Holdout Confusion Matrix")
        fig.tight_layout()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_path)
        plt.close(fig)
    except Exception as exc:
        print(f"[anomaly_detector] Warning: could not save confusion matrix plot: {exc}")


def train_anomaly_detector(n_train: int = 4000, seed: int = 42) -> dict[str, Any]:
    start = time.time()
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(seed)

    train_normal_df = generate_synthetic_normal(n_train, rng)
    # Include a small realistic contamination rate inside training baseline? Keep clean baseline + 4% mild outliers for realistic decision threshold
    val_normal_df = generate_synthetic_normal(600, rng)
    val_anom_df = generate_synthetic_anomalies(120, rng)
    test_normal_df = generate_synthetic_normal(800, rng)
    test_anom_df = generate_synthetic_anomalies(200, rng)

    # Save reproducible synthetic datasets
    train_normal_df.to_csv(DATASET_DIR / "synthetic_baseline_train.csv", index=False)
    test_df = pd.concat([test_normal_df, test_anom_df], ignore_index=True)
    test_df.to_csv(DATASET_DIR / "synthetic_labeled_test.csv", index=False)

    X_train_raw = _extract_matrix(train_normal_df)
    X_val = _extract_matrix(pd.concat([val_normal_df, val_anom_df], ignore_index=True))
    y_val = np.concatenate([np.zeros(len(val_normal_df)), np.ones(len(val_anom_df))]).astype(int)
    X_test = _extract_matrix(test_df)
    y_test = test_df["label"].to_numpy(dtype=int)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train_raw)
    X_val_s = scaler.transform(X_val)
    X_test_s = scaler.transform(X_test)

    # Compute baseline summary stats for interpretable z-score explanations
    baseline_stats = {}
    for col in [
        "failed_login_count",
        "hour_of_day",
        "session_duration_minutes",
        "access_frequency_per_hour",
        "unique_resources_accessed",
        "bytes_transferred_mb",
    ]:
        vals = train_normal_df[col].to_numpy(dtype=float)
        baseline_stats[col] = {
            "mean": round(float(np.mean(vals)), 4),
            "std": round(float(max(1e-3, np.std(vals))), 4),
            "p95": round(float(np.percentile(vals, 95)), 4),
            "p99": round(float(np.percentile(vals, 99)), 4),
        }

    model = IsolationForest(
        n_estimators=250,
        max_samples="auto",
        contamination=0.03,
        random_state=seed,
        n_jobs=-1,
    )
    model.fit(X_train_s)

    # Record baseline decision_function percentiles for 0-100 anomaly score calibration
    train_scores = model.decision_function(X_train_s)
    score_ref = {
        "p01": round(float(np.percentile(train_scores, 1)), 6),
        "p05": round(float(np.percentile(train_scores, 5)), 6),
        "p50": round(float(np.percentile(train_scores, 50)), 6),
        "p95": round(float(np.percentile(train_scores, 95)), 6),
        "min": round(float(np.min(train_scores)), 6),
        "max": round(float(np.max(train_scores)), 6),
    }

    def _eval(Xs: np.ndarray, ys: np.ndarray) -> dict[str, Any]:
        raw_pred = model.predict(Xs)
        preds = (raw_pred == -1).astype(int)
        # Negate decision_function so higher = more anomalous
        anom_scores = -model.decision_function(Xs)
        cm = confusion_matrix(ys, preds, labels=[0, 1]).tolist()
        return {
            "accuracy": round(float(accuracy_score(ys, preds)), 6),
            "precision": round(float(precision_score(ys, preds, zero_division=0)), 6),
            "recall": round(float(recall_score(ys, preds, zero_division=0)), 6),
            "f1": round(float(f1_score(ys, preds, zero_division=0)), 6),
            "roc_auc": round(float(roc_auc_score(ys, anom_scores)), 6),
            "confusion_matrix": cm,
        }

    val_metrics = _eval(X_val_s, y_val)
    test_metrics = _eval(X_test_s, y_test)

    cm_plot_path = REPORTS_DIR / "anomaly_detector_confusion_matrix.png"
    _save_confusion_matrix_plot(test_metrics["confusion_matrix"], cm_plot_path)

    model_version = "1.0.0"
    artifact_path = MODEL_DIR / "anomaly_detector.joblib"
    bundle = {
        "model": model,
        "scaler": scaler,
        "feature_names": BEHAVIOR_FEATURE_NAMES,
        "baseline_stats": baseline_stats,
        "score_reference": score_ref,
        "model_name": "anomaly_detector",
        "model_version": model_version,
        "dataset": "Synthetic Authorized Activity Baseline (LYNX AI)",
        "is_synthetic_benchmark": True,
        "test_metrics": test_metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, artifact_path)

    elapsed = round(time.time() - start, 2)
    report = {
        "model_name": "anomaly_detector",
        "display_name": "Isolation Forest Behavioral Anomaly Detector",
        "model_version": model_version,
        "status": "trained",
        "dataset_source": "Synthetic generator inside app/ai/anomaly_detector/train.py",
        "dataset_name": "Synthetic Authorized Activity Baseline (LYNX AI)",
        "dataset_license": "MIT / Project-generated synthetic data (no real user logs)",
        "is_synthetic_benchmark": True,
        "raw_rows": int(n_train + len(test_df)),
        "clean_rows_used": int(n_train),
        "class_distribution": {
            "train_normal_baseline": int(n_train),
            "test_normal_0": int((y_test == 0).sum()),
            "test_synthetic_anomaly_1": int((y_test == 1).sum()),
        },
        "preprocessing": (
            "Circular sin/cos encoding for hour_of_day, off-hours distance from 13:00 midpoint, "
            "and StandardScaler fitted strictly on normal baseline training events."
        ),
        "training_configuration": {
            "n_estimators": 250,
            "max_samples": "auto",
            "contamination": 0.03,
            "random_state": seed,
        },
        "splits": {"train_baseline": int(n_train), "val_synthetic": int(len(y_val)), "test_synthetic": int(len(y_test))},
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "baseline_stats": baseline_stats,
        "artifact_path": str(artifact_path),
        "confusion_matrix_plot": str(cm_plot_path),
        "hardware": {"platform": platform.platform(), "device": "CPU (scikit-learn IsolationForest)"},
        "training_duration_seconds": elapsed,
        "known_limitations": [
            "Evaluation metrics are measured against SYNTHETIC labeled anomaly scenarios, not real enterprise breach telemetry.",
            "In production, re-train on authorized organization-specific baseline logs.",
            "An anomaly represents a statistical deviation from baseline, NOT proof of a cyberattack.",
        ],
        "reproduce_command": "python -m app.ai.anomaly_detector.train",
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    (REPORTS_DIR / "anomaly_detector_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[anomaly_detector] DONE in {elapsed}s | synthetic test F1={test_metrics['f1']:.5f} AUC={test_metrics['roc_auc']:.5f} | saved {artifact_path}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LYNX AI Isolation Forest anomaly detector")
    parser.add_argument("--n-train", type=int, default=4000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    train_anomaly_detector(n_train=args.n_train, seed=args.seed)


if __name__ == "__main__":
    main()
