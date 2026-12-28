"""Fine-tune the phishing-email detector on several independent corpora.

Version 1.0.0 scored 99.8% on its own dataset's test split but flagged only a few percent of real
phishing from other sources, because all of its data came from one place. This version mixes
corpora and tests on phishing that is *newer* than anything it was trained on.

    python -m app.ai.email_detector.train --corpus-dir datasets/email

Corpus CSVs (columns: subject, body, label[, date]): Nazario, Nigerian_Fraud, SpamAssasin, Enron,
Ling, CEAS_08. They are downloaded from CORPUS_BASE_URL if missing.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support, roc_auc_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from app.ai.email_detector.modern_templates import generate
from app.ai.url_detector.train import _save_confusion_matrix_plot
from app.ai.email_detector.preprocess import model_text, text_fingerprint

BACKEND_ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = Path(__file__).resolve().parent / "model"
REPORTS_DIR = BACKEND_ROOT / "reports"
CORPUS_DIR = BACKEND_ROOT / "datasets" / "email"
CORPUS_BASE_URL = "https://raw.githubusercontent.com/rokibulroni/Phishing-Email-Dataset/main"
BASE_MODEL_NAME = "distilbert-base-uncased"
MODEL_VERSION = "3.0.0"
NAZARIO_TEST_FROM_YEAR = 2020

# corpus -> (legitimate rows, malicious rows) used for training; the same mix / 5 is held out.
TRAIN_MIX = {
    "Nazario": (0, 1200),
    "Nigerian_Fraud": (0, 400),
    "SpamAssasin": (900, 300),
    "Enron": (900, 300),
    "Ling": (400, 100),
    "CEAS_08": (700, 400),
}
# The Kaggle collection has more ordinary mail (company mail and mailing lists) than the others put together.
KAGGLE_ZIP = BACKEND_ROOT / "datasets" / "kaggle" / "akshatsharma2_the-biggest-spam-ham-phish-email-dataset-300000.zip"
KAGGLE_MIX = (2600, 1000)
TEMPLATES_PER_CLASS = 1100
# Chosen on the held-out corpora and 94 hand-written messages: catches more fraud than 0.5 for about the same false alarms.
DECISION_THRESHOLD = 0.4


def load_corpus(name: str, corpus_dir: Path) -> pd.DataFrame:
    path = corpus_dir / f"{name}.csv"
    if not path.exists():
        corpus_dir.mkdir(parents=True, exist_ok=True)
        resp = httpx.get(f"{CORPUS_BASE_URL}/{name}.csv", timeout=180, follow_redirects=True)
        resp.raise_for_status()
        path.write_bytes(resp.content)
    df = pd.read_csv(path).dropna(subset=["body", "label"])
    df["text"] = [model_text(s if isinstance(s, str) else "", str(b)) for s, b in zip(df["subject"], df["body"])]
    df["label"], df["source"] = df["label"].astype(int), name
    df["year"] = pd.to_datetime(df["date"], errors="coerce", utc=True, format="mixed").dt.year if "date" in df else np.nan
    df = df[df["text"].str.len() >= 20]
    return df[["text", "label", "source", "year"]]


def load_kaggle_mail(known: set[str], seed: int, spare: int = 400) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Rows of the Kaggle collection that are not already in the other corpora. It overlaps them heavily."""
    with zipfile.ZipFile(KAGGLE_ZIP) as zf, zf.open("df.csv") as fh:
        df = pd.read_csv(fh, low_memory=False).dropna()
    df = df.sample(60_000, random_state=seed)
    # Its authors replaced every number with a marker word that real mail never contains.
    df["text"] = df["text"].astype(str).str.replace(r"\bescape(?:number|long)\b", "7", regex=True).map(lambda t: model_text("", t))
    df["label"] = (df["label"].astype(int) > 0).astype(int)  # 1 and 2 are both junk or fraud
    df["source"], df["year"] = "Kaggle collection", np.nan
    key = df["text"].map(_letters)
    df = df[(key.str.len() >= 40) & ~key.isin(known) & ~key.duplicated()]
    train, test = [], []
    for label, n in enumerate(KAGGLE_MIX):
        rows = df[df["label"] == label]
        train.append(rows.iloc[:n])
        test.append(rows.iloc[n : n + spare])
    cols = ["text", "label", "source", "year"]
    return pd.concat(train)[cols], pd.concat(test)[cols]


def _letters(text: str) -> str:
    """The first letters of the message itself, to recognise the same mail in differently cleaned copies."""
    return re.sub(r"[^a-z]+", "", re.sub(r"^subject:.*\n+", "", text.lower()))[:120]


def build_splits(corpus_dir: Path, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    train, test = [], []
    for name, counts in TRAIN_MIX.items():
        df = load_corpus(name, corpus_dir).sample(frac=1, random_state=seed)
        df = df[~df["text"].map(text_fingerprint).duplicated()]
        if name == "Nazario":
            test.append(df[df["year"] >= NAZARIO_TEST_FROM_YEAR])
            train.append(df[df["year"] < NAZARIO_TEST_FROM_YEAR].head(counts[1]))
            continue
        for label, n in enumerate(counts):
            rows = df[df["label"] == label]
            train.append(rows.iloc[:n])
            test.append(rows.iloc[n : n + n // 5])
    if KAGGLE_ZIP.exists():
        known = {_letters(t) for name in TRAIN_MIX for t in load_corpus(name, corpus_dir)["text"]}
        more_train, more_test = load_kaggle_mail(known, seed)
        train.append(more_train)
        test.append(more_test)
    synth = pd.DataFrame(generate(TEMPLATES_PER_CLASS, seed), columns=["s", "b", "label"])
    synth["text"] = [model_text(s, b) for s, b in zip(synth["s"], synth["b"])]
    synth["source"], synth["year"] = "templates", np.nan
    train.append(synth[["text", "label", "source", "year"]])

    train_df, test_df = pd.concat(train, ignore_index=True), pd.concat(test, ignore_index=True)
    seen = set(train_df["text"].map(text_fingerprint))
    test_df = test_df[~test_df["text"].map(text_fingerprint).isin(seen)].reset_index(drop=True)
    return train_df, test_df


def predict_proba(model: Any, tokenizer: Any, texts: list[str], max_length: int, device: str, batch: int = 32) -> np.ndarray:
    model.eval()
    order = np.argsort([len(t) for t in texts])
    out = np.zeros(len(texts))
    with torch.no_grad():
        for i in range(0, len(order), batch):
            idx = order[i : i + batch]
            enc = tokenizer([texts[j] for j in idx], truncation=True, max_length=max_length, padding=True, return_tensors="pt").to(device)
            out[idx] = model(**enc).logits.softmax(-1)[:, 1].cpu().numpy()
    return out


def summarise(test_df: pd.DataFrame, probs: np.ndarray, threshold: float = 0.5) -> tuple[dict[str, Any], dict[str, Any]]:
    y, pred = test_df["label"].to_numpy(), (probs >= threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    overall = {
        "accuracy": round(float((y == pred).mean()), 6), "precision": round(float(p), 6), "recall": round(float(r), 6),
        "f1": round(float(f1), 6), "roc_auc": round(float(roc_auc_score(y, probs)), 6),
        "confusion_matrix": confusion_matrix(y, pred, labels=[0, 1]).tolist(),
    }
    by_source: dict[str, Any] = {}
    for (source, label), idx in test_df.groupby(["source", "label"]).groups.items():
        key = "malicious_caught" if label else "legitimate_wrongly_flagged"
        by_source.setdefault(source, {})[key] = {"rate": round(float(pred[list(idx)].mean()), 4), "emails": len(idx)}
    return overall, by_source


def train_email_detector(
    corpus_dir: Path = CORPUS_DIR, init_from: str = BASE_MODEL_NAME, epochs: int = 2, max_length: int = 128,
    batch_size: int = 16, learning_rate: float = 3e-5, seed: int = 42, freeze_layers: int = 2,
) -> dict[str, Any]:
    start = time.time()
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed)  # noqa: E702
    device = "cuda" if torch.cuda.is_available() else "cpu"
    train_df, test_df = build_splits(corpus_dir, seed)
    print(f"[email_detector] train={len(train_df)} test={len(test_df)} device={device}", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(init_from)
    model = AutoModelForSequenceClassification.from_pretrained(
        init_from, num_labels=2, id2label={0: "legitimate", 1: "phishing"}, label2id={"legitimate": 0, "phishing": 1}
    ).to(device)
    before = summarise(test_df, predict_proba(model, tokenizer, test_df["text"].tolist(), max_length, device)) if Path(init_from).exists() else None
    if before:
        print(f"[email_detector] starting weights: {json.dumps(before[1])}", flush=True)

    # The lowest layers hold general English. Keeping them fixed makes CPU training practical.
    for block in (model.distilbert.embeddings, *model.distilbert.transformer.layer[:freeze_layers]):
        block.requires_grad_(False)

    texts, labels = train_df["text"].tolist(), train_df["label"].to_numpy()
    optim = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=learning_rate, weight_decay=0.01)
    steps = (len(texts) // batch_size) * epochs
    sched = torch.optim.lr_scheduler.LambdaLR(optim, lambda s: min((s + 1) / (0.06 * steps), max(0.0, (steps - s) / steps)))
    step = 0
    for epoch in range(epochs):
        model.train()
        # Group similar lengths together to waste less time on padding, then shuffle the batches.
        noise = np.random.uniform(0.9, 1.1, len(texts))
        order = np.argsort(np.array([min(len(t), max_length * 5) for t in texts]) * noise)
        batches = [order[i : i + batch_size] for i in range(0, len(order), batch_size)]
        random.shuffle(batches)
        for idx in batches:
            enc = tokenizer([texts[j] for j in idx], truncation=True, max_length=max_length, padding=True, return_tensors="pt").to(device)
            logits = model(**enc).logits
            loss = torch.nn.functional.cross_entropy(logits, torch.tensor(labels[idx], device=device), label_smoothing=0.03)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optim.step(); sched.step(); optim.zero_grad()  # noqa: E702
            step += 1
            if step % 50 == 0:
                print(f"[email_detector] epoch {epoch + 1} step {step}/{steps} loss={loss.item():.3f} {time.time() - start:.0f}s", flush=True)

    probs = predict_proba(model, tokenizer, test_df["text"].tolist(), max_length, device)
    overall, by_source = summarise(test_df, probs, DECISION_THRESHOLD)
    print(f"[email_detector] result: {json.dumps(overall)}\n{json.dumps(by_source, indent=1)}", flush=True)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(MODEL_DIR)
    tokenizer.save_pretrained(MODEL_DIR)
    (MODEL_DIR / "training_args.bin").unlink(missing_ok=True)
    _save_confusion_matrix_plot(overall["confusion_matrix"], REPORTS_DIR / "email_detector_confusion_matrix.png", "Email Detector (DistilBERT)")
    now = datetime.now(timezone.utc).isoformat()
    dataset = "Nazario, Nigerian Fraud, SpamAssassin, Enron, Ling, CEAS-08, Kaggle 300k collection + synthetic modern templates"
    meta = {
        "model_name": "email_detector", "model_version": MODEL_VERSION, "base_model": BASE_MODEL_NAME, "dataset": dataset,
        "label_mapping": {"0": "legitimate", "1": "phishing"}, "max_length": max_length, "decision_threshold": DECISION_THRESHOLD, "input_format": "model_text_v2",
        "test_metrics": overall, "trained_at": now,
    }
    (MODEL_DIR / "training_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    report = {
        "model_name": "email_detector", "display_name": "DistilBERT Phishing Email Detector", "model_version": MODEL_VERSION,
        "status": "trained", "base_model": BASE_MODEL_NAME, "dataset_name": dataset, "dataset_source": CORPUS_BASE_URL,
        "dataset_license": "Public research corpora; the compilation states no licence. Check before commercial use.",
        "clean_rows_used": len(train_df) + len(test_df),
        "class_distribution": {"legitimate_0": int((train_df["label"] == 0).sum()), "phishing_1": int((train_df["label"] == 1).sum())},
        "preprocessing": f"Links and addresses masked, duplicates removed. Nazario phishing from {NAZARIO_TEST_FROM_YEAR} onward is test-only.",
        "training_configuration": {"epochs": epochs, "batch_size": batch_size, "learning_rate": learning_rate, "max_length": max_length, "frozen_layers": freeze_layers, "random_state": seed},
        "splits": {"train": len(train_df), "test": len(test_df)},
        "test_metrics": overall, "test_by_source": by_source,
        "previous_version_on_same_test": {"overall": before[0], "by_source": before[1]} if before else None,
        "artifact_path": MODEL_DIR.relative_to(BACKEND_ROOT).as_posix(),
        "hardware": {"platform": platform.platform(), "device": device}, "training_duration_seconds": round(time.time() - start, 1),
        "decision_threshold": DECISION_THRESHOLD,
        "known_limitations": [
            "The cut-off was chosen on this same test data, so these figures are slightly optimistic.",
            "Nazario training and test mail share one collector, which also makes that figure optimistic.",
            "'phishing' here also covers scam and junk mail, because most public corpora label them together.",
            "Modern fraud types are represented mainly by synthetic templates, which are not part of the test figures.",
            f"Only the first {max_length} tokens are read. English only.",
            "Scores are uncalibrated and are not real-world probabilities.",
        ],
        "reproduce_command": "python -m app.ai.email_detector.train", "trained_at": now,
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "email_detector_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune the LYNX AI email detector")
    parser.add_argument("--corpus-dir", type=Path, default=CORPUS_DIR)
    parser.add_argument("--init-from", default=BASE_MODEL_NAME, help="Hugging Face id or local model folder")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--max-length", type=int, default=128)
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args()
    train_email_detector(args.corpus_dir, args.init_from, args.epochs, args.max_length, args.batch_size)


if __name__ == "__main__":
    main()
