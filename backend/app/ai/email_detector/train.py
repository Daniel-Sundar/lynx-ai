"""Fine-tune DistilBERT for phishing email detection using Hugging Face Datasets.

Dataset: drorrabin/phishing_emails-data
Base model: distilbert-base-uncased
Label mapping: 0 = legitimate email, 1 = phishing email

Command:
    python -m app.ai.email_detector.train
"""

from __future__ import annotations

import argparse
import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
from datasets import Dataset, load_dataset
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    Trainer,
    TrainingArguments,
)

from app.ai.email_detector.preprocess import clean_email_text, text_fingerprint

BACKEND_ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = Path(__file__).resolve().parent / "model"
REPORTS_DIR = BACKEND_ROOT / "reports"

DATASET_ID = "drorrabin/phishing_emails-data"
BASE_MODEL_NAME = "distilbert-base-uncased"


def _resolve_columns(df: pd.DataFrame) -> tuple[str, str]:
    cols_lower = {c.lower(): c for c in df.columns}
    label_col = None
    for cand in ("label", "labels", "class", "target", "is_phishing", "email type", "email_type"):
        if cand in cols_lower:
            label_col = cols_lower[cand]
            break

    text_col = None
    for cand in ("text", "email text", "body", "email", "message", "content", "email_text"):
        if cand in cols_lower:
            text_col = cols_lower[cand]
            break

    if text_col is None:
        # Pick longest average string column excluding label
        str_cols = [c for c in df.columns if c != label_col and df[c].dtype == object]
        if str_cols:
            text_col = max(str_cols, key=lambda c: df[c].astype(str).str.len().mean())

    if text_col is None or label_col is None:
        raise ValueError(f"Could not infer text/label columns from {list(df.columns)}")
    return text_col, label_col


def _map_labels(series: pd.Series) -> tuple[np.ndarray, str]:
    unique_vals = sorted(series.dropna().unique().tolist(), key=lambda x: str(x))
    lower_set = {str(v).strip().lower() for v in unique_vals}

    if lower_set.issubset({"0", "1", "0.0", "1.0"}):
        arr = series.astype(float).astype(int).to_numpy()
        return arr, f"Numeric binary labels verified: {unique_vals} (0=legitimate, 1=phishing)."

    mapping: dict[Any, int] = {}
    for v in unique_vals:
        s = str(v).strip().lower()
        if any(k in s for k in ("phish", "spam", "malicious", "scam", "fraud")):
            mapping[v] = 1
        elif any(k in s for k in ("safe", "legit", "ham", "benign", "normal")):
            mapping[v] = 0

    if len(mapping) == len(unique_vals) and set(mapping.values()) == {0, 1}:
        arr = series.map(mapping).astype(int).to_numpy()
        return arr, f"String labels mapped: { {str(k): v for k, v in mapping.items()} }"

    raise ValueError(f"Ambiguous label values in dataset: {unique_vals}")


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
            cmap="Purples",
            xticklabels=["Pred Legit (0)", "Pred Phishing (1)"],
            yticklabels=["True Legit (0)", "True Phishing (1)"],
            ax=ax,
        )
        ax.set_title("LYNX AI — Email Detector (DistilBERT)\nTest Confusion Matrix")
        fig.tight_layout()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_path)
        plt.close(fig)
    except Exception as exc:
        print(f"[email_detector] Warning: could not save confusion matrix plot: {exc}")


def _compute_metrics(eval_pred) -> dict[str, float]:
    logits, labels = eval_pred
    exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
    probs = exp_logits[:, 1] / np.sum(exp_logits, axis=-1, keepdims=True)[:, 0]
    preds = np.argmax(logits, axis=-1)
    return {
        "accuracy": float(accuracy_score(labels, preds)),
        "precision": float(precision_score(labels, preds, zero_division=0)),
        "recall": float(recall_score(labels, preds, zero_division=0)),
        "f1": float(f1_score(labels, preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, probs)) if len(np.unique(labels)) > 1 else 0.0,
    }


def train_email_detector(
    max_samples: int | None = None,
    epochs: int | None = None,
    max_length: int = 256,
    batch_size: int | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    start = time.time()
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    use_cuda = torch.cuda.is_available()
    device_label = torch.cuda.get_device_name(0) if use_cuda else "CPU"
    print(f"[email_detector] Device: {device_label} (cuda={use_cuda})")

    if max_samples is None:
        max_samples = 16000 if use_cuda else 2500
    if epochs is None:
        epochs = 2 if use_cuda else 1
    if batch_size is None:
        batch_size = 16 if use_cuda else 8
    grad_accum = 2 if use_cuda else 4

    print(f"[email_detector] Loading dataset '{DATASET_ID}' from Hugging Face ...")
    raw_ds = load_dataset(DATASET_ID)
    frames = [raw_ds[split].to_pandas() for split in raw_ds.keys()]
    df = pd.concat(frames, ignore_index=True)
    raw_rows = len(df)
    print(f"[email_detector] Loaded {raw_rows:,} raw rows across splits {list(raw_ds.keys())}; columns={list(df.columns)}")

    text_col, label_col = _resolve_columns(df)
    # Concatenate subject if separate column exists
    subj_col = next((c for c in df.columns if c.lower() == "subject" and c != text_col), None)

    df = df.dropna(subset=[text_col, label_col]).copy()
    if subj_col:
        df["__text"] = (
            "Subject: " + df[subj_col].fillna("").astype(str) + "\n\n" + df[text_col].astype(str)
        ).map(clean_email_text)
    else:
        df["__text"] = df[text_col].astype(str).map(clean_email_text)

    df = df[df["__text"].str.len() >= 15].copy()
    y_all, label_note = _map_labels(df[label_col])
    df["label"] = y_all

    # Deduplicate by normalized fingerprint to prevent train/val/test leakage
    df["__fp"] = df["__text"].map(text_fingerprint)
    dup_count = int(df.duplicated(subset=["__fp"]).sum())
    df = df.drop_duplicates(subset=["__fp"]).drop(columns=["__fp"]).reset_index(drop=True)
    print(f"[email_detector] {label_note} | removed {dup_count:,} duplicates | clean={len(df):,}")

    capped_note = None
    if max_samples and len(df) > max_samples:
        df, _ = train_test_split(df, train_size=max_samples, stratify=df["label"], random_state=seed)
        df = df.reset_index(drop=True)
        capped_note = f"Stratified sample of {max_samples:,} unique emails used for resource-aware fine-tuning."
        print(f"[email_detector] {capped_note}")

    class_dist = {
        "legitimate_0": int((df["label"] == 0).sum()),
        "phishing_1": int((df["label"] == 1).sum()),
    }

    # Stratified 70 / 15 / 15 split
    train_df, temp_df = train_test_split(df[["__text", "label"]], test_size=0.30, stratify=df["label"], random_state=seed)
    val_df, test_df = train_test_split(temp_df, test_size=0.50, stratify=temp_df["label"], random_state=seed)

    train_df = train_df.rename(columns={"__text": "text"}).reset_index(drop=True)
    val_df = val_df.rename(columns={"__text": "text"}).reset_index(drop=True)
    test_df = test_df.rename(columns={"__text": "text"}).reset_index(drop=True)

    print(f"[email_detector] Splits -> train={len(train_df):,}, val={len(val_df):,}, test={len(test_df):,}")
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL_NAME)

    def _tokenize(batch):
        return tokenizer(batch["text"], truncation=True, max_length=max_length)

    train_ds = Dataset.from_pandas(train_df, preserve_index=False).map(_tokenize, batched=True, remove_columns=["text"])
    val_ds = Dataset.from_pandas(val_df, preserve_index=False).map(_tokenize, batched=True, remove_columns=["text"])
    test_ds = Dataset.from_pandas(test_df, preserve_index=False).map(_tokenize, batched=True, remove_columns=["text"])

    model = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL_NAME,
        num_labels=2,
        id2label={0: "legitimate", 1: "phishing"},
        label2id={"legitimate": 0, "phishing": 1},
    )

    tmp_ckpt_dir = BACKEND_ROOT / "artifacts" / "email_trainer_tmp"
    tmp_ckpt_dir.mkdir(parents=True, exist_ok=True)

    total_steps = max(1, (len(train_ds) // max(1, batch_size * grad_accum)) * epochs)
    warmup_steps = max(10, int(total_steps * 0.1))

    training_args = TrainingArguments(
        output_dir=str(tmp_ckpt_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size * 2,
        gradient_accumulation_steps=grad_accum,
        learning_rate=2e-5,
        weight_decay=0.01,
        warmup_steps=warmup_steps,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        fp16=use_cuda,
        dataloader_num_workers=0,
        logging_steps=50,
        save_total_limit=1,
        report_to="none",
        seed=seed,
    )

    trainer_kwargs: dict[str, Any] = {
        "model": model,
        "args": training_args,
        "train_dataset": train_ds,
        "eval_dataset": val_ds,
        "data_collator": DataCollatorWithPadding(tokenizer=tokenizer),
        "compute_metrics": _compute_metrics,
    }
    try:
        trainer = Trainer(processing_class=tokenizer, **trainer_kwargs)
    except TypeError:
        trainer = Trainer(tokenizer=tokenizer, **trainer_kwargs)

    print(f"[email_detector] Starting fine-tuning ({epochs} epoch(s), max_len={max_length}, batch={batch_size}x{grad_accum}) ...")
    trainer.train()

    val_pred_out = trainer.predict(val_ds)
    val_metrics_raw = _compute_metrics((val_pred_out.predictions, val_pred_out.label_ids))
    val_preds = np.argmax(val_pred_out.predictions, axis=-1)
    val_metrics = {
        **{k: round(float(v), 6) for k, v in val_metrics_raw.items()},
        "confusion_matrix": confusion_matrix(val_pred_out.label_ids, val_preds, labels=[0, 1]).tolist(),
    }

    test_pred_out = trainer.predict(test_ds)
    test_metrics_raw = _compute_metrics((test_pred_out.predictions, test_pred_out.label_ids))
    test_preds = np.argmax(test_pred_out.predictions, axis=-1)
    test_cm = confusion_matrix(test_pred_out.label_ids, test_preds, labels=[0, 1]).tolist()
    test_metrics = {
        **{k: round(float(v), 6) for k, v in test_metrics_raw.items()},
        "confusion_matrix": test_cm,
    }

    cm_plot_path = REPORTS_DIR / "email_detector_confusion_matrix.png"
    _save_confusion_matrix_plot(test_cm, cm_plot_path)

    model_version = "1.0.0"
    trainer.save_model(str(MODEL_DIR))
    tokenizer.save_pretrained(str(MODEL_DIR))

    meta = {
        "model_name": "email_detector",
        "model_version": model_version,
        "base_model": BASE_MODEL_NAME,
        "dataset": DATASET_ID,
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "max_length": max_length,
        "test_metrics": test_metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    (MODEL_DIR / "training_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # Clean up temporary checkpoints to save disk space
    import shutil
    shutil.rmtree(tmp_ckpt_dir, ignore_errors=True)

    elapsed = round(time.time() - start, 2)
    limitations = [
        "Urgent or security-related language in legitimate emails can trigger false positives; combine NLP scores with URL and sender signals.",
        f"Inputs longer than {max_length} tokens are truncated during classification.",
        "Model probabilities are raw softmax outputs and not guaranteed calibrated across all organizational email corpora.",
    ]
    if capped_note:
        limitations.append(capped_note)

    report = {
        "model_name": "email_detector",
        "display_name": "DistilBERT Phishing Email Detector",
        "model_version": model_version,
        "status": "trained",
        "base_model": BASE_MODEL_NAME,
        "dataset_source": f"https://huggingface.co/datasets/{DATASET_ID}",
        "dataset_name": DATASET_ID,
        "dataset_license": "See Hugging Face dataset card (drorrabin/phishing_emails-data)",
        "raw_rows": raw_rows,
        "duplicates_removed": dup_count,
        "clean_rows_used": int(len(df)),
        "class_distribution": class_dist,
        "label_mapping_note": label_note,
        "preprocessing": (
            "HTML entity unescaping, tag stripping, verbose routing-header removal, whitespace "
            "normalization, and SHA-256 normalized text deduplication prior to stratified splitting."
        ),
        "training_configuration": {
            "epochs": epochs,
            "batch_size": batch_size,
            "gradient_accumulation_steps": grad_accum,
            "effective_batch_size": batch_size * grad_accum,
            "learning_rate": 2e-5,
            "max_length": max_length,
            "fp16": use_cuda,
            "random_state": seed,
        },
        "splits": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "artifact_path": str(MODEL_DIR),
        "confusion_matrix_plot": str(cm_plot_path),
        "hardware": {"platform": platform.platform(), "device": device_label, "cuda": use_cuda},
        "training_duration_seconds": elapsed,
        "known_limitations": limitations,
        "reproduce_command": "python -m app.ai.email_detector.train",
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    (REPORTS_DIR / "email_detector_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[email_detector] DONE in {elapsed}s | test F1={test_metrics['f1']:.5f} AUC={test_metrics['roc_auc']:.5f} | saved {MODEL_DIR}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune LYNX AI DistilBERT email detector")
    parser.add_argument("--max-samples", type=int, default=None)
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    train_email_detector(
        max_samples=args.max_samples,
        epochs=args.epochs,
        max_length=args.max_length,
        batch_size=args.batch_size,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
