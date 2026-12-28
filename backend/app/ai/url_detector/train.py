"""Train the XGBoost Phishing URL Detector on UCI PhiUSIIL Phishing URL Dataset.

Command:
    python -m app.ai.url_detector.train
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import platform
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from app.ai.url_detector import domains
from app.ai.url_detector.domains import (
    DATA_DIR,
    RISKY_TLDS,
    SHORTENERS,
    is_shared_host,
    registrable_domain,
    split_host,
)
from app.ai.url_detector.features import (
    FEATURE_NAMES,
    extract_canonical_host_features,
    features_to_vector,
)
from app.ai.url_detector.policy import apply_url_policy

BACKEND_ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = BACKEND_ROOT / "datasets" / "url"
MODEL_DIR = Path(__file__).resolve().parent / "model"
SCHEMA_PATH = Path(__file__).resolve().parent / "feature_schema.json"
REPORTS_DIR = BACKEND_ROOT / "reports"

PHIUSIIL_ZIP_URL = (
    "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
)
DATASET_LICENSE = (
    "PhiUSIIL: CC BY 4.0 (UCI, ID 967). Malicious URLs: CC0. Phishing Site URLs: Open Database License."
)
# Below 1 the model must be surer before it calls a link phishing. Set on validation data to keep false alarms low.
PHISHING_WEIGHT = 0.5


def download_phiusiil_dataset(dataset_dir: Path = DATASET_DIR) -> Path:
    """Download and extract the official UCI PhiUSIIL CSV if not already cached."""
    dataset_dir.mkdir(parents=True, exist_ok=True)
    csv_files = list(dataset_dir.glob("*.csv"))
    if csv_files:
        return csv_files[0]

    zip_path = dataset_dir / "phiusiil.zip"
    print(f"[url_detector] Downloading UCI PhiUSIIL dataset from {PHIUSIIL_ZIP_URL} ...")
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        resp = client.get(PHIUSIIL_ZIP_URL)
        resp.raise_for_status()
        zip_path.write_bytes(resp.content)

    with zipfile.ZipFile(io.BytesIO(zip_path.read_bytes())) as zf:
        csv_names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
        if not csv_names:
            raise RuntimeError("No CSV file found inside PhiUSIIL zip archive.")
        target_name = Path(csv_names[0]).name
        out_csv = dataset_dir / target_name
        out_csv.write_bytes(zf.read(csv_names[0]))

    print(f"[url_detector] Extracted dataset to {out_csv}")
    return out_csv


KAGGLE_DIR = BACKEND_ROOT / "datasets" / "kaggle"
_HOSTNAME = re.compile(r"[a-z0-9.-]+\.[a-z0-9-]{2,}")


def _host_of(url: object) -> str:
    text = str(url).strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", text, re.I):
        text = "http://" + text
    try:
        host = (urlsplit(text).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""
    return host if _HOSTNAME.fullmatch(host) else ""


def load_kaggle_hosts(popular: list[str]) -> pd.DataFrame:
    """Hosts from two Kaggle link collections, if their archives are in datasets/kaggle.

    `sid321axn/malicious-urls-dataset` (phishing and malware against benign; defaced sites are left out because
    their addresses are ordinary) and `taruntiwarihp/phishing-site-urls`. Hosts the lists disagree on are dropped,
    and so are well-known websites listed as bad, where only one page was bad and not the site.
    """
    files = {
        "sid321axn_malicious-urls-dataset.zip": ("malicious_phish.csv", "url", "type", {"benign": 0, "phishing": 1, "malware": 1}),
        "taruntiwarihp_phishing-site-urls.zip": ("phishing_site_urls.csv", "URL", "Label", {"good": 0, "bad": 1}),
    }
    parts = []
    for name, (member, url_col, label_col, labels) in files.items():
        if not (KAGGLE_DIR / name).exists():
            continue
        with zipfile.ZipFile(KAGGLE_DIR / name) as zf, zf.open(member) as fh:
            raw = pd.read_csv(fh)
        parts.append(pd.DataFrame({"host": raw[url_col].map(_host_of), "target": raw[label_col].map(labels)}))
    if not parts:
        return pd.DataFrame(columns=["host", "target"])
    both = pd.concat(parts).dropna()
    mean = both[both["host"] != ""].groupby("host")["target"].mean()
    out = mean[mean.isin([0, 1])].astype(int).reset_index()
    known = {registrable_domain(h) for h in popular[:20_000]}
    listed_wrongly = out["host"].map(lambda h: registrable_domain(h) in known and not is_shared_host(h)) & (out["target"] == 1)
    return out[~listed_wrongly]


UMBRELLA_ZIP_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
_INFRA_LABEL = re.compile(r"\d{4,}|[0-9a-f]{8,}|--|cdn|edge|akamai|dns|^ns\d|telemetry|metrics|beacon")


def load_popular_hosts(dataset_dir: Path = DATASET_DIR, limit: int = 100_000) -> list[str]:
    """Popular real-world hostnames (Cisco Umbrella Top 1M), most popular first.

    PhiUSIIL's legitimate class contains only `www.` home pages. These rows add ordinary
    subdomains such as `docs.`, `mail.` and `accounts.`. Machine-generated names are skipped.
    """
    path = dataset_dir / "umbrella-top-1m.csv.zip"
    if not path.exists():
        dataset_dir.mkdir(parents=True, exist_ok=True)
        with httpx.Client(timeout=120.0, follow_redirects=True) as client:
            resp = client.get(UMBRELLA_ZIP_URL)
            resp.raise_for_status()
            path.write_bytes(resp.content)
    hosts: list[str] = []
    with zipfile.ZipFile(path) as zf, zf.open(zf.namelist()[0]) as fh:
        for line in io.TextIOWrapper(fh, encoding="utf-8"):
            host = line.strip().split(",", 1)[-1].lower()
            if host.count(".") < 1 or host.count(".") > 3 or "_" in host or _INFRA_LABEL.search(host):
                continue
            hosts.append(host)
            if len(hosts) >= limit:
                break
    return hosts


def build_trusted_domains(popular: list[str], phishing_hosts: list[str], size: int = 5000) -> list[str]:
    """Most popular registrable domains, minus any that also host phishing in the TRAINING split."""
    abused = {registrable_domain(h) for h in phishing_hosts}
    out: dict[str, None] = {}
    for host in popular:
        reg = registrable_domain(host)
        if reg in abused or reg in SHORTENERS or is_shared_host(reg) or split_host(reg)[2].split(".")[-1] in RISKY_TLDS:
            continue
        out.setdefault(reg)
        if len(out) >= size:
            break
    return sorted(out)


def _detect_and_verify_labels(df: pd.DataFrame, url_col: str, label_col: str) -> tuple[pd.Series, str]:
    """Verify PhiUSIIL label convention programmatically.

    In UCI PhiUSIIL, label=1 denotes LEGITIMATE and label=0 denotes PHISHING.
    We verify via HTTPS ratio & well-known domains before inverting to LYNX AI's
    standard convention (1 = phishing, 0 = legitimate).
    """
    unique_vals = sorted(df[label_col].dropna().unique().tolist())
    if unique_vals != [0, 1]:
        raise ValueError(f"Expected binary labels [0, 1], found {unique_vals}")

    # Check if 'HasObfuscation' or 'IsHTTPS' exists for sanity verification
    sample_0 = df[df[label_col] == 0][url_col].astype(str)
    sample_1 = df[df[label_col] == 1][url_col].astype(str)
    https_rate_0 = sample_0.str.lower().str.startswith("https://").mean()
    https_rate_1 = sample_1.str.lower().str.startswith("https://").mean()
    has_major_1 = sample_1.str.contains(r"https://www\.(?:google|microsoft|apple|wikipedia|github)\.", regex=True).any()
    has_major_0 = sample_0.str.contains(r"https://www\.(?:google|microsoft|apple|wikipedia|github)\.", regex=True).any()

    if https_rate_1 >= https_rate_0 and (has_major_1 or not has_major_0):
        # Confirmed PhiUSIIL mapping: original 1=legitimate, 0=phishing -> invert!
        note = (
            f"Verified PhiUSIIL raw label mapping: raw 1=legitimate (HTTPS={https_rate_1:.3f}), "
            f"raw 0=phishing (HTTPS={https_rate_0:.3f}). Inverted to LYNX standard: 1=phishing, 0=legitimate."
        )
        return (1 - df[label_col].astype(int)), note

    note = (
        f"Verified direct label mapping: raw 1=phishing (HTTPS={https_rate_1:.3f}), "
        f"raw 0=legitimate (HTTPS={https_rate_0:.3f})."
    )
    return df[label_col].astype(int), note


def _save_confusion_matrix_plot(cm: list[list[int]], out_path: Path, title: str = "URL Detector (XGBoost)") -> None:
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
            cmap="Blues",
            xticklabels=["Pred Legit (0)", "Pred Phishing (1)"],
            yticklabels=["True Legit (0)", "True Phishing (1)"],
            ax=ax,
        )
        ax.set_title(f"LYNX AI — {title}\nTest Confusion Matrix")
        fig.tight_layout()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_path)
        plt.close(fig)
    except Exception as exc:
        print(f"[url_detector] Warning: could not save confusion matrix plot: {exc}")


def _evaluate_binary(model: XGBClassifier, X: np.ndarray, y: np.ndarray) -> dict[str, Any]:
    probs = model.predict_proba(X)[:, 1]
    preds = (probs >= 0.5).astype(int)
    cm = confusion_matrix(y, preds, labels=[0, 1]).tolist()
    return {
        "accuracy": round(float(accuracy_score(y, preds)), 6),
        "precision": round(float(precision_score(y, preds, zero_division=0)), 6),
        "recall": round(float(recall_score(y, preds, zero_division=0)), 6),
        "f1": round(float(f1_score(y, preds, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y, probs)), 6),
        "confusion_matrix": cm,
    }


def train_url_detector(max_samples: int | None = None, seed: int = 42) -> dict[str, Any]:
    start = time.time()
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    csv_path = download_phiusiil_dataset(DATASET_DIR)
    print(f"[url_detector] Loading {csv_path} ...")
    df = pd.read_csv(csv_path)
    raw_rows = len(df)
    raw_cols = list(df.columns)

    url_col = next((c for c in df.columns if c.lower() == "url"), None)
    label_col = next((c for c in df.columns if c.lower() == "label"), None)
    if not url_col or not label_col:
        raise ValueError(f"Dataset missing URL or label column. Columns: {raw_cols}")

    dropped_webpage_cols = [c for c in raw_cols if c not in (url_col, label_col)]
    missing_before = int(df[[url_col, label_col]].isna().sum().sum())

    df = df[[url_col, label_col]].dropna().copy()
    df[url_col] = df[url_col].astype(str).str.strip()
    df = df[df[url_col].str.len() > 4]
    df["__norm_url"] = df[url_col].str.lower()
    dup_count = int(df.duplicated(subset=["__norm_url"]).sum())
    df = df.drop_duplicates(subset=["__norm_url"]).drop(columns=["__norm_url"]).reset_index(drop=True)

    y_all, label_mapping_note = _detect_and_verify_labels(df, url_col, label_col)
    print(f"[url_detector] {label_mapping_note}")
    df["target"] = y_all

    # Optional stratified cap for faster iteration if requested
    if max_samples and len(df) > max_samples:
        df, _ = train_test_split(
            df, train_size=max_samples, stratify=df["target"], random_state=seed
        )
        df = df.reset_index(drop=True)

    df["source"] = "phiusiil"
    df["__host"] = df[url_col].map(lambda u: (urlsplit(u).hostname or "").removeprefix("www."))
    df = df[df["__host"] != ""].reset_index(drop=True)
    unique_hosts = int(df["__host"].nunique())

    # Audit HTTPS, www., and path-slash collection biases honestly
    url_lower = df[url_col].str.lower()
    is_https_series = url_lower.str.startswith("https://")
    has_www_series = url_lower.str.contains(r"://www\.", regex=True)
    has_slash_series = url_lower.str.split("://", n=1).str[-1].str.contains("/", regex=False)
    https_by_class = {
        "legitimate_https_ratio": round(float(is_https_series[df["target"] == 0].mean()), 4),
        "phishing_https_ratio": round(float(is_https_series[df["target"] == 1].mean()), 4),
        "legitimate_www_ratio": round(float(has_www_series[df["target"] == 0].mean()), 4),
        "phishing_www_ratio": round(float(has_www_series[df["target"] == 1].mean()), 4),
        "legitimate_path_slash_ratio": round(float(has_slash_series[df["target"] == 0].mean()), 4),
        "phishing_path_slash_ratio": round(float(has_slash_series[df["target"] == 1].mean()), 4),
    }
    print(f"[url_detector] Dataset collection-bias audit: {https_by_class}")

    popular = load_popular_hosts(DATASET_DIR)
    phishing_regs = set(df.loc[df["target"] == 1, "__host"].map(registrable_domain))
    extra = [h for h in popular if registrable_domain(h) not in phishing_regs]
    df = pd.concat(
        [
            df[[url_col, "target", "source", "__host"]],
            pd.DataFrame({url_col: [f"https://{h}" for h in extra], "target": 0, "source": "umbrella", "__host": extra}),
        ],
        ignore_index=True,
    )
    kaggle = load_kaggle_hosts(popular)
    kaggle = kaggle[~kaggle["host"].isin(set(df["__host"]))]
    df = pd.concat(
        [df, pd.DataFrame({url_col: "https://" + kaggle["host"], "target": kaggle["target"], "source": "kaggle", "__host": kaggle["host"]})],
        ignore_index=True,
    )
    df["target"] = df["target"].astype(int)
    # One row per host, and every registrable domain stays inside a single split (no leakage).
    df = df.drop_duplicates(subset=["__host", "target"]).reset_index(drop=True)
    df["group"] = df["__host"].map(
        lambda h: h if is_shared_host(h) else registrable_domain(h)
    )
    bucket = df["group"].map(lambda g: int(hashlib.sha256(f"{seed}:{g}".encode()).hexdigest(), 16) % 100)
    train_mask, val_mask, test_mask = bucket < 70, (bucket >= 70) & (bucket < 85), bucket >= 85

    trusted = build_trusted_domains(popular, df.loc[train_mask & (df["target"] == 1), "__host"].tolist())
    (DATA_DIR / "trusted_domains.txt").write_text(
        "# Well-known registrable domains. Generated by train.py from Cisco Umbrella Top 1M, minus domains seen\n"
        "# hosting phishing in the training split. Review and edit freely.\n" + "\n".join(trusted) + "\n",
        encoding="utf-8",
    )
    domains.trusted_domains.cache_clear()

    print(f"[url_detector] Extracting {len(FEATURE_NAMES)} host features for {len(df):,} unique hosts ...")
    X = np.asarray(
        [features_to_vector(extract_canonical_host_features(u, already_normalized=True)) for u in df[url_col]],
        dtype=np.float32,
    )
    y = df["target"].to_numpy(dtype=np.int32)
    X_train, y_train = X[train_mask], y[train_mask]
    X_val, y_val = X[val_mask], y[val_mask]
    X_test, y_test = X[test_mask], y[test_mask]

    # Hyperparameter selection on validation split (compact, reproducible search)
    candidates = [
        {"n_estimators": 300, "max_depth": 6, "learning_rate": 0.05, "subsample": 0.8, "colsample_bytree": 0.8},
        {"n_estimators": 450, "max_depth": 8, "learning_rate": 0.05, "subsample": 0.85, "colsample_bytree": 0.8},
    ]
    best_model = None
    best_cfg = None
    best_val_f1 = -1.0
    for cfg in candidates:
        cand = XGBClassifier(
            **cfg,
            eval_metric="logloss",
            tree_method="hist",
            n_jobs=-1,
            early_stopping_rounds=25,
            random_state=seed,
            scale_pos_weight=PHISHING_WEIGHT,
        )
        cand.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
        val_metrics = _evaluate_binary(cand, X_val, y_val)
        print(f"[url_detector] Candidate {cfg} -> val F1={val_metrics['f1']:.5f}, AUC={val_metrics['roc_auc']:.5f}")
        if val_metrics["f1"] > best_val_f1:
            best_val_f1 = val_metrics["f1"]
            best_model = cand
            best_cfg = cfg

    assert best_model is not None and best_cfg is not None
    val_metrics = _evaluate_binary(best_model, X_val, y_val)
    test_metrics = _evaluate_binary(best_model, X_test, y_test)

    test_df = df[test_mask]
    probs = best_model.predict_proba(X_test)[:, 1]
    policy_scores = np.array([apply_url_policy(u, float(p) * 100)["score"] for u, p in zip(test_df[url_col], probs)])
    model_flag, final_flag = probs >= 0.5, policy_scores >= 50

    def _rates(flags: np.ndarray) -> dict[str, float]:
        src, tgt = test_df["source"].to_numpy(), test_df["target"].to_numpy()
        return {
            "phishing_caught": round(float(flags[(tgt == 1) & (src == "phiusiil")].mean()), 4),
            "false_alarms_homepages": round(float(flags[(tgt == 0) & (src == "phiusiil")].mean()), 4),
            "false_alarms_popular_subdomains": round(float(flags[src == "umbrella"].mean()), 4),
            **({"kaggle_phishing_caught": round(float(flags[(tgt == 1) & (src == "kaggle")].mean()), 4),
                "kaggle_false_alarms": round(float(flags[(tgt == 0) & (src == "kaggle")].mean()), 4)} if (src == "kaggle").any() else {}),
        }

    breakdown = {
        "model_only": _rates(model_flag),
        "model_plus_ownership_policy": _rates(final_flag),
        "at_least_a_caution_shown": _rates(policy_scores >= 25),
    }
    print(f"[url_detector] Held-out breakdown: {json.dumps(breakdown)}")

    # Top feature importances
    importances = best_model.feature_importances_
    top_features = sorted(
        [{"feature": name, "importance": round(float(imp), 6)} for name, imp in zip(FEATURE_NAMES, importances)],
        key=lambda d: d["importance"],
        reverse=True,
    )[:15]

    model_version = "3.0.0"
    artifact_path = MODEL_DIR / "url_detector.joblib"
    cm_plot_path = REPORTS_DIR / "url_detector_confusion_matrix.png"
    _save_confusion_matrix_plot(test_metrics["confusion_matrix"], cm_plot_path)

    schema_payload = {
        "model_name": "url_detector",
        "model_version": model_version,
        "feature_names": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "raw_url_only": True,
        "excluded_webpage_columns_count": len(dropped_webpage_cols),
        "excluded_webpage_columns_sample": dropped_webpage_cols[:20],
        "dataset_https_audit": https_by_class,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    SCHEMA_PATH.write_text(json.dumps(schema_payload, indent=2), encoding="utf-8")

    bundle = {
        "model": best_model,
        "feature_names": FEATURE_NAMES,
        "model_name": "url_detector",
        "model_version": model_version,
        "label_mapping": {0: "legitimate", 1: "phishing"},
        "dataset": "UCI PhiUSIIL + Cisco Umbrella Top 1M + two Kaggle link collections",
        "test_metrics": test_metrics,
        "dataset_https_audit": https_by_class,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, artifact_path)

    elapsed = round(time.time() - start, 2)
    class_dist = {
        "legitimate_0": int((y == 0).sum()),
        "phishing_1": int((y == 1).sum()),
    }

    report = {
        "model_name": "url_detector",
        "display_name": "XGBoost Phishing URL Detector",
        "model_version": model_version,
        "status": "trained",
        "dataset_source": PHIUSIIL_ZIP_URL,
        "dataset_name": "UCI PhiUSIIL (ID 967) + Cisco Umbrella Top 1M + two Kaggle link collections",
        "dataset_license": DATASET_LICENSE,
        "raw_rows": raw_rows,
        "missing_values_dropped": missing_before,
        "duplicates_removed": dup_count,
        "clean_rows_used": int(len(df)),
        "unique_hosts": unique_hosts,
        "class_distribution": class_dist,
        "label_mapping_note": label_mapping_note,
        "preprocessing": (
            "Host-only features split by the Public Suffix List; scheme, www. and path excluded because they encode how "
            "PhiUSIIL was collected. Popular real subdomains added as legitimate examples. One row per host, "
            "split by registrable domain so no domain appears in two splits."
        ),
        "excluded_columns_count": len(dropped_webpage_cols),
        "training_configuration": {
            **best_cfg,
            "best_iteration": int(getattr(best_model, "best_iteration", best_cfg["n_estimators"])),
            "tree_method": "hist",
            "eval_metric": "logloss",
            "random_state": seed,
        },
        "splits": {"train": int(len(X_train)), "val": int(len(X_val)), "test": int(len(X_test))},
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "held_out_breakdown": breakdown,
        "dataset_https_audit": https_by_class,
        "top_features": top_features,
        "artifact_path": artifact_path.relative_to(BACKEND_ROOT).as_posix(),
        "feature_schema_path": SCHEMA_PATH.relative_to(BACKEND_ROOT).as_posix(),
        "confusion_matrix_plot": cm_plot_path.relative_to(BACKEND_ROOT).as_posix(),
        "hardware": {"platform": platform.platform(), "device": "CPU (XGBoost hist, all cores)"},
        "training_duration_seconds": elapsed,
        "known_limitations": [
            "About 30% of the phishing hosts in this dataset sit on free hosting (web.app, weebly...), where it has almost no "
            "legitimate examples. The model alone would condemn every such page, so the domain rules lower those to a "
            "caution unless there is other evidence. That costs recall and avoids flagging ordinary free websites.",
            "Judges the hostname, not the page. A hacked but otherwise normal website looks normal to this model.",
            "The false-alarm rate on popular subdomains uses the same source as the trusted list, so the "
            "'model_plus_ownership_policy' figure for that row is optimistic; see 'model_only' for the raw rate.",
            "Scores are uncalibrated and are not real-world probabilities.",
        ],
        "reproduce_command": "python -m app.ai.url_detector.train",
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    report_path = REPORTS_DIR / "url_detector_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[url_detector] DONE in {elapsed}s | test F1={test_metrics['f1']:.5f} AUC={test_metrics['roc_auc']:.5f} | saved {artifact_path}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LYNX AI XGBoost URL detector")
    parser.add_argument("--max-samples", type=int, default=None, help="Optional stratified cap")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    train_url_detector(max_samples=args.max_samples, seed=args.seed)


if __name__ == "__main__":
    main()
