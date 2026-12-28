"""Finds SQL injection and script (XSS) attacks in web requests."""

from __future__ import annotations

import html
import io
import json
import re
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

import joblib
import numpy as np
import pandas as pd

_REQUEST = re.compile(r"\"?\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S.*?)(?:\s+HTTP/\d(?:\.\d)?\"?|\"|$)")
CLASSES = ["normal", "sqli", "xss"]
MODEL_PATH = Path(__file__).resolve().parent / "model" / "web.joblib"


def request_target(line: str) -> str | None:
    """The address asked for, from a web server log line."""
    m = _REQUEST.search(line)
    return m.group(1) if m else None


def clean(text: str) -> str:
    """Undo the encodings attackers hide behind, then drop details that carry no meaning."""
    s = str(text)[:2000]
    for _ in range(2):
        s = html.unescape(unquote_plus(s))
    return re.sub(r"\s+", " ", re.sub(r"\d+", "0", s.lower())).strip()


def _training_rows() -> pd.DataFrame:
    from app.ai.log_detector.prepare import archive

    def read(ref: str, name: str, **kw: Any) -> pd.DataFrame:
        with zipfile.ZipFile(archive(ref)) as zf:
            return pd.read_csv(io.BytesIO(zf.read(name)), low_memory=False, on_bad_lines="skip", **kw)

    parts = []
    a = read("sajid576/sql-injection-dataset", "Modified_SQL_Dataset.csv")
    parts.append(pd.DataFrame({"text": a["Query"], "y": a["Label"].map({0: "normal", 1: "sqli"}), "src": "sql"}))
    for name in ("sqli.csv", "sqliv2.csv"):
        b = read("syedsaqlainhussain/sql-injection-dataset", name, encoding="utf-16")
        parts.append(pd.DataFrame({"text": b.iloc[:, 0], "y": pd.to_numeric(b.iloc[:, 1], errors="coerce").map({0: "normal", 1: "sqli"}), "src": "sql"}))
    c = read("syedsaqlainhussain/cross-site-scripting-xss-dataset-for-deep-learning", "XSS_dataset.csv")
    parts.append(pd.DataFrame({"text": c["Sentence"], "y": c["Label"].map({0: "normal", 1: "xss"}), "src": "xss"}))
    # Ordinary web addresses, so that everyday requests are not mistaken for attacks.
    d = read("sid321axn/malicious-urls-dataset", "malicious_phish.csv")
    d = d[d["type"] == "benign"]["url"].astype(str).str.replace(r"^(?:https?://)?[^/]+", "", regex=True)
    d = d[d.str.len() > 1]
    d = pd.concat([d[d.str.contains("?", regex=False)].sample(40_000, random_state=42), d.sample(40_000, random_state=42)])
    parts.append(pd.DataFrame({"text": d, "y": "normal", "src": "web address"}))
    df = pd.concat(parts, ignore_index=True).dropna()
    df["clean"] = df["text"].map(clean)
    df = df[df["clean"].str.len() > 1]
    agree = df.groupby("clean")["y"].transform("nunique") == 1  # the same text with two labels teaches nothing
    return df[agree].drop_duplicates("clean").reset_index(drop=True)


def train_web_detector() -> dict[str, Any]:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    from app.ai.log_detector.train import VERSION, measure, pick_threshold, report, split_by

    start = time.time()
    df = _training_rows()
    # Many rows are one attack with different random words. Keep such copies on the same side of the split.
    counts = df["clean"].str.findall(r"[a-z_]+").explode().value_counts()
    common = set(counts[counts >= 40].index)
    key = df["clean"].map(lambda s: re.sub(r"[a-z_]+", lambda m: m[0] if m[0] in common else "w", s)[:120])
    key = np.where(df["y"] == "normal", df["clean"], key).astype(str)
    train, val, test = split_by(key)
    pipe = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=5, max_features=60_000, sublinear_tf=True, dtype=np.float32),
        LogisticRegression(C=20, max_iter=400, class_weight="balanced"),
    )
    y = df["y"].to_numpy(dtype=str)
    pipe.fit(df["clean"][train], y[train])
    score = 1 - pipe.predict_proba(df["clean"])[:, list(pipe.classes_).index("normal")]
    threshold = pick_threshold(score[val], y[val] != "normal", 0.001)
    metrics = measure(score[test], y[test], threshold)
    src = df["src"].to_numpy(dtype=str)
    alarms = {s: round(float((score[test & (y == "normal") & (src == s)] > threshold).mean()), 5) for s in np.unique(src)}
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": pipe, "threshold": threshold, "expected_false_alarms": max(0.0003, alarms["web address"]), "version": VERSION, "dataset": "Kaggle SQL injection and XSS collections"}, MODEL_PATH, compress=3)
    return report("web", "Two SQL injection collections, one XSS collection, ordinary web addresses", {"train": train.sum(), "val": val.sum(), "test": test.sum()}, y, threshold, metrics, [
        "Knows SQL injection and script injection only, not other attacks on websites.", "Shows that an attack was tried, not that it worked.",
    ], start, {"false_alarms_by_source": alarms})


class WebAttackDetector:
    def __init__(self, path: Path = MODEL_PATH) -> None:
        self.bundle = joblib.load(path)

    def predict(self, lines: list[str]) -> tuple[np.ndarray, np.ndarray]:
        """Attack probability and kind for each request."""
        pipe = self.bundle["model"]
        p = pipe.predict_proba([clean(x) for x in lines])
        names = np.array(pipe.classes_)
        normal = list(names).index("normal")
        attack = np.delete(p, normal, axis=1)
        return 1 - p[:, normal], np.delete(names, normal)[attack.argmax(axis=1)]


if __name__ == "__main__":
    print(json.dumps(train_web_detector(), indent=2))
