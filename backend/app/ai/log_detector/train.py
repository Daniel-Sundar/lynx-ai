"""Train the log and file checkers.

    python -m app.ai.log_detector.prepare        # network archives -> compact tables (a few minutes)
    python -m app.ai.log_detector.train          # all formats, or name some: ... train nsl_kdd web

Every format gets its own model because the files measure different things. Results are always measured
on blocks of traffic, machines or malware families that were not trained on.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier

from app.ai.log_detector.formats import FORMATS, KDD_COLUMNS, NORMAL, to_matrix
from app.ai.log_detector.prepare import BACKEND_ROOT, OUT, archive
from app.ai.log_detector.web import train_web_detector

MODEL_DIR = Path(__file__).resolve().parent / "model"
REPORT = BACKEND_ROOT / "reports" / "log_detector_report.json"
SEED = 42
VERSION = "1.0.0"


def bucket(key: str) -> int:
    return int(hashlib.sha256(f"{SEED}:{key}".encode()).hexdigest(), 16) % 100


def split_by(keys: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    uniq, inv = np.unique(keys, return_inverse=True)
    b = np.array([bucket(k) for k in uniq])[inv]
    return b < 70, (b >= 70) & (b < 85), b >= 85


def cap_rows(y: np.ndarray, mask: np.ndarray, normal: int, attack: int) -> np.ndarray:
    rng = np.random.default_rng(SEED)
    keep = []
    for fam in np.unique(y[mask]):
        idx = np.flatnonzero(mask & (y == fam))
        cap = normal if fam == NORMAL else attack
        keep.append(idx if len(idx) <= cap else rng.choice(idx, cap, replace=False))
    return np.sort(np.concatenate(keep))


def fit(x: np.ndarray, y: np.ndarray, tr: np.ndarray, va: np.ndarray, rounds: int = 220, depth: int = 7) -> tuple[XGBClassifier, list[str]]:
    classes = [NORMAL, *sorted(set(y[tr]) - {NORMAL})]
    code = {c: i for i, c in enumerate(classes)}
    va = va[np.isin(y[va], classes)]
    ytr, yva = np.array([code[v] for v in y[tr]]), np.array([code[v] for v in y[va]])
    weight = lambda t: (len(t) / (len(classes) * np.maximum(np.bincount(t, minlength=len(classes)), 1))[t]) ** 0.5  # noqa: E731
    model = XGBClassifier(
        n_estimators=rounds, max_depth=depth, learning_rate=0.15, subsample=0.8, colsample_bytree=0.7, min_child_weight=5,
        tree_method="hist", max_bin=128, n_jobs=-1, early_stopping_rounds=15, random_state=SEED,
        eval_metric="logloss" if len(classes) == 2 else "mlogloss",
    )
    model.fit(x[tr], ytr, sample_weight=weight(ytr), eval_set=[(x[va], yva)], verbose=False)
    return model, classes


def attack_probability(model: XGBClassifier, x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    p = model.predict_proba(x)
    return 1 - p[:, 0], p


def pick_threshold(score: np.ndarray, is_attack: np.ndarray, max_false_alarms: float) -> float:
    """Lowest cut-off that keeps false alarms on ordinary rows under the limit, never below 0.2."""
    return float(round(max(0.2, np.quantile(score[~is_attack], 1 - max_false_alarms)), 4)) if (~is_attack).any() else 0.5


def measure(score: np.ndarray, y: np.ndarray, threshold: float) -> dict[str, Any]:
    truth, pred = y != NORMAL, score > threshold
    out: dict[str, Any] = {
        "accuracy": accuracy_score(truth, pred), "precision": precision_score(truth, pred, zero_division=0),
        "recall": recall_score(truth, pred, zero_division=0), "f1": f1_score(truth, pred, zero_division=0),
        "roc_auc": roc_auc_score(truth, score) if truth.any() and (~truth).any() else None,
        "false_alarm_rate": float(pred[~truth].mean()) if (~truth).any() else None,
    }
    out = {k: round(float(v), 4) if v is not None else None for k, v in out.items()}
    out["confusion_matrix"] = confusion_matrix(truth, pred, labels=[False, True]).tolist()
    out["caught_by_type"] = {f: {"rate": round(float(pred[y == f].mean()), 4), "rows": int((y == f).sum())} for f in np.unique(y) if f != NORMAL}
    return out


def train_table(
    fmt: str, x: np.ndarray, y: np.ndarray, tr: np.ndarray, va: np.ndarray, te: np.ndarray, *, dataset: str,
    columns: list[str] | None = None, categories: dict[str, list[str]] | None = None, max_false_alarms: float = 0.005,
    limitations: list[str], extra: dict[str, Any] | None = None, rounds: int = 220, depth: int = 7, unseen_false_alarms: float = 0,
) -> dict[str, Any]:
    start = time.time()
    model, classes = fit(x, y, tr, va, rounds, depth)
    threshold = pick_threshold(attack_probability(model, x[va])[0], y[va] != NORMAL, max_false_alarms)
    metrics = measure(attack_probability(model, x[te])[0], y[te], threshold)
    save(fmt, {
        "kind": "classifier", "model": model, "classes": classes, "threshold": threshold, "columns": columns or FORMATS[fmt]["columns"],
        "categories": categories or {}, "expected_false_alarms": max(metrics["false_alarm_rate"] or 0, max_false_alarms, unseen_false_alarms),
        "dataset": dataset,
    })
    return report(fmt, dataset, {"train": len(tr), "val": len(va), "test": len(te)}, y, threshold, metrics, limitations, start, extra)


def save(fmt: str, bundle: dict[str, Any]) -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({**bundle, "format": fmt, "version": VERSION, "trained_at": datetime.now(timezone.utc).isoformat()}, MODEL_DIR / f"{fmt}.joblib", compress=3)


def report(fmt, dataset, splits, y, threshold, metrics, limitations, start, extra=None) -> dict[str, Any]:
    entry = {
        "dataset": dataset, "splits": {k: int(v) for k, v in splits.items()}, "rows_by_type": {k: int(v) for k, v in zip(*np.unique(y, return_counts=True))},
        "threshold": threshold, "test_metrics": metrics, "known_limitations": limitations, "training_seconds": round(time.time() - start, 1), **(extra or {}),
    }
    print(f"[{fmt}] {json.dumps({k: entry[k] for k in ('splits', 'threshold', 'test_metrics', *(extra or {}))}, default=str)}", flush=True)
    return entry


# ---------------------------------------------------------------- one function per format

def _load_prepared(prefix: str) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    files = sorted(OUT.glob(f"{prefix}__*.npz"))
    if not files:
        raise FileNotFoundError("Run `python -m app.ai.log_detector.prepare` first.")
    parts = [np.load(f) for f in files]
    return (np.concatenate([p["x"] for p in parts]), np.concatenate([p["y"] for p in parts]),
            np.concatenate([p["block"] for p in parts]), np.concatenate([np.full(len(p["y"]), str(p["source"])) for p in parts]))


def train_cic_flow() -> dict[str, Any]:
    a, b = _load_prepared("improved"), _load_prepared("cic2017")
    x, y, block, source = (np.concatenate([i, j]) for i, j in zip(a, b))
    train, val, test = split_by(block)
    # The honest question is how it does on a network it has never seen: learn 2018, test on the 2017 lab.
    new = source == "improved2018"
    tr, va = cap_rows(y, new & train, 250_000, 40_000), cap_rows(y, new & val, 60_000, 10_000)
    model, _ = fit(x, y, tr, va, rounds=120)
    thr = pick_threshold(attack_probability(model, x[va])[0], y[va] != NORMAL, 0.005)
    other = np.flatnonzero(source == "improved2017")
    cross = measure(attack_probability(model, x[other])[0], y[other], thr)
    print("[cic_flow] unseen network", json.dumps(cross), flush=True)
    return train_table(
        "cic_flow", x, y, cap_rows(y, train, 300_000, 60_000), cap_rows(y, val, 80_000, 12_000), np.flatnonzero(test),
        dataset="CIC-IDS2017 + corrected CIC-IDS2017 + CSE-CIC-IDS2018",
        extra={"trained_on_2018_tested_on_2017_network": cross}, unseen_false_alarms=cross["false_alarm_rate"],
        limitations=["Both networks are laboratory set-ups. On a network it has not seen, expect results closer to the "
                     "'trained on 2018, tested on 2017' figures than to the main test figures."],
    )


def train_iot_flow() -> dict[str, Any]:
    x, y, block, _ = _load_prepared("iot")
    train, val, test = split_by(block)
    return train_table(
        "iot_flow", x, y, cap_rows(y, train, 200_000, 60_000), cap_rows(y, val, 40_000, 12_000), np.flatnonzero(test),
        dataset="CIC-IoT2023", max_false_alarms=0.01,
        limitations=["Recorded in one laboratory with 105 smart devices.", "Attacks that look like ordinary browsing (web attacks, password guessing, spoofing) are caught far less often than floods."],
    )


def _csv(ref: str, name: str, **kw) -> pd.DataFrame:
    with zipfile.ZipFile(archive(ref)) as zf:
        return pd.read_csv(io.BytesIO(zf.read(name)), low_memory=False, **kw)


def _categories(df: pd.DataFrame, columns: list[str]) -> dict[str, list[str]]:
    return {c: sorted(df[c].astype(str).str.strip().str.lower().unique()) for c in columns}


def train_unsw_flow() -> dict[str, Any]:
    ref, fmt = "mrwellsdavid/unsw-nb15", "unsw_flow"
    a, b = _csv(ref, "UNSW_NB15_training-set.csv"), _csv(ref, "UNSW_NB15_testing-set.csv")
    big, small = (a, b) if len(a) > len(b) else (b, a)  # the two file names are swapped in this copy
    fam = {"normal": NORMAL, "exploits": "intrusion", "backdoor": "intrusion", "backdoors": "intrusion", "shellcode": "intrusion", "worms": "malware",
           "reconnaissance": "scan", "analysis": "scan", "fuzzers": "scan", "dos": "dos", "generic": "intrusion"}
    cats = _categories(big, FORMATS[fmt]["categorical"])
    x = np.concatenate([to_matrix(d, fmt, FORMATS[fmt]["columns"], cats) for d in (big, small)])
    y = np.concatenate([d["attack_cat"].astype(str).str.strip().str.lower().map(fam).to_numpy(dtype=str) for d in (big, small)])
    seen = {r.tobytes() for r in x[: len(big)]}
    fresh = np.array([len(big) + i for i, r in enumerate(x[len(big):]) if r.tobytes() not in seen])
    rng = np.random.default_rng(SEED).permutation(len(big))
    cut = int(len(big) * 0.85)
    return train_table(
        fmt, x, y, np.sort(rng[:cut]), np.sort(rng[cut:]), fresh, dataset="UNSW-NB15 (official training and test files)", categories=cats, max_false_alarms=0.01,
        extra={"test_rows_removed_because_also_in_training": int(len(small) - len(fresh))},
        limitations=["Laboratory traffic from 2015.", "The official test file is not like the training file, so false alarms are much higher there than in training."],
    )


KDD_FAMILY = {
    "dos": "back land neptune pod smurf teardrop apache2 udpstorm processtable worm mailbomb",
    "scan": "satan ipsweep nmap portsweep mscan saint",
    "brute_force": "guess_passwd",
    "intrusion": "ftp_write imap phf multihop warezmaster warezclient spy xlock xsnoop snmpguess snmpgetattack httptunnel sendmail named "
                 "buffer_overflow loadmodule rootkit perl sqlattack xterm ps",
}


def train_nsl_kdd() -> dict[str, Any]:
    ref, fmt = "hassan06/nslkdd", "nsl_kdd"
    names = {n: f for f, words in KDD_FAMILY.items() for n in words.split()} | {"normal": NORMAL}
    a, b = (_csv(ref, n, header=None, names=[*KDD_COLUMNS, "label", "difficulty"]) for n in ("KDDTrain+.txt", "KDDTest+.txt"))
    cats = _categories(a, FORMATS[fmt]["categorical"])
    x = np.concatenate([to_matrix(d, fmt, KDD_COLUMNS, cats) for d in (a, b)])
    y = np.concatenate([d["label"].map(names).to_numpy(dtype=str) for d in (a, b)])
    new_attack = np.concatenate([np.zeros(len(a), bool), (~b["label"].isin(set(a["label"]))).to_numpy()])
    rng = np.random.default_rng(SEED).permutation(len(a))
    cut = int(len(a) * 0.85)
    out = train_table(
        fmt, x, y, np.sort(rng[:cut]), np.sort(rng[cut:]), np.arange(len(a), len(x)), dataset="NSL-KDD (official KDDTest+)", categories=cats, max_false_alarms=0.01,
        limitations=["Traffic from 1998. Useful for coursework files in this format, not for today's networks.", "The official test file contains 17 attacks that are absent from training; many are missed."],
    )
    bundle = joblib.load(MODEL_DIR / f"{fmt}.joblib")
    out["attacks_never_seen_in_training_caught"] = round(float((attack_probability(bundle["model"], x[new_attack])[0] > bundle["threshold"]).mean()), 4)
    return out


def train_memory_scan() -> dict[str, Any]:
    ref, fmt = "luccagodoy/obfuscated-malware-memory-2022-cic", "memory_scan"
    df = _csv(ref, "Obfuscated-MalMem2022.csv").drop_duplicates()
    columns = [c for c in df.columns if c not in ("Category", "Class")]
    part = df["Category"].str.split("-")
    y = part.str[0].str.lower().map({"benign": NORMAL}).fillna(part.str[0].str.lower()).to_numpy(dtype=str)
    family = part.str[1].fillna("").to_numpy(dtype=str)
    x = to_matrix(df, fmt, columns)
    # Several memory scans come from each malware file, so split on the file; ordinary scans in blocks.
    key = np.where(y == NORMAL, [f"benign{i // 100}" for i in range(len(df))], part.str[:3].str.join("-").to_numpy(dtype=str))
    train, val, test = split_by(key)
    unseen = {}
    for fam in sorted(set(family) - {""}):
        out_mask = family == fam
        m, _ = fit(x, y, np.flatnonzero((train | val) & ~out_mask), np.flatnonzero(val & ~out_mask), 60, 4)
        unseen[fam] = round(float((attack_probability(m, x[out_mask])[0] > 0.5).mean()), 4)
    return train_table(
        fmt, x, y, *(np.flatnonzero(m) for m in (train, val, test)), dataset="CIC-MalMem-2022", columns=columns, rounds=120, depth=5, max_false_alarms=0.01,
        extra={"caught_when_that_malware_family_was_left_out_of_training": unseen},
        limitations=["Needs a table made by VolMemLyzer from a memory dump; it does not read programs or dumps directly.",
                     "All ordinary scans come from a small number of similar virtual machines, so results on real computers will be worse.", "The kind of malware shown is a rough guess."],
    )


def train_android_app() -> dict[str, Any]:
    ref, fmt = "shashwatwork/android-malware-dataset-for-machine-learning", "android_app"
    df = _csv(ref, "drebin-215-dataset-5560malware-9476-benign.csv")
    columns = [c for c in df.columns if c != "class"]
    before = len(df)
    x = to_matrix(df, fmt, columns)
    y = df["class"].map({"S": "malware", "B": NORMAL}).to_numpy(dtype=str)
    key = np.array([hashlib.md5(r.tobytes()).hexdigest() for r in x])
    _, first = np.unique(key, return_index=True)
    first.sort()
    x, y, key = x[first], y[first], key[first]
    train, val, test = split_by(key)
    return train_table(
        fmt, x, y, *(np.flatnonzero(m) for m in (train, val, test)), dataset="Drebin-215", columns=columns, max_false_alarms=0.01, rounds=200, depth=6,
        extra={"duplicates_removed": before - len(first)},
        limitations=["Apps from 2010 to 2012; newer malware is not represented.", "Needs a table of app features; it does not open APK files."],
    )


def train_host_log() -> dict[str, Any]:
    """BETH has no attacks in its training file, so this learns what normal looks like and flags the rest."""
    start, ref, fmt = time.time(), "katehighnam/beth-dataset", "host_log"
    cols = FORMATS[fmt]["columns"]
    tr, va, te = (_csv(ref, f"labelled_{n}_data.csv", usecols=[*cols, "evil"]) for n in ("training", "validation", "testing"))
    xs = [to_matrix(d, fmt, cols) for d in (tr, va, te)]
    clean = xs[0][(tr["evil"] == 0).to_numpy()]
    scaler = StandardScaler().fit(clean)
    model = IsolationForest(n_estimators=150, max_samples=4096, random_state=SEED, n_jobs=-1).fit(scaler.transform(clean))
    val_score, test_score = (-model.score_samples(scaler.transform(x)) for x in xs[1:])
    threshold = float(np.quantile(val_score[(va["evil"] == 0).to_numpy()], 0.99))
    y = np.where(te["evil"] == 1, "unusual", NORMAL)
    metrics = measure(test_score, y, threshold)
    save(fmt, {"kind": "isolation", "model": model, "scaler": scaler, "threshold": threshold, "columns": cols, "categories": {},
               "expected_false_alarms": max(0.01, metrics["false_alarm_rate"]), "dataset": "BETH"})
    return report(fmt, "BETH (real servers, attacked in 2021)", {"train": len(clean), "val": len(va), "test": len(te)}, y, threshold, metrics, [
        "Flags activity that is unlike the training servers. Unusual is not the same as harmful.", "The test file contains one main attack, so the catch rate says little about other attacks.",
    ], start)


JOBS = {
    "nsl_kdd": train_nsl_kdd, "unsw_flow": train_unsw_flow, "memory_scan": train_memory_scan, "android_app": train_android_app,
    "host_log": train_host_log, "web": train_web_detector, "iot_flow": train_iot_flow, "cic_flow": train_cic_flow,
}


def train_log_detector(only: list[str] | None = None) -> dict[str, Any]:
    done = json.loads(REPORT.read_text(encoding="utf-8")) if REPORT.exists() else {"formats": {}}
    for name in only or JOBS:
        done["formats"][name] = JOBS[name]()
        done.update(model_name="log_detector", display_name="Log and file checkers", model_version=VERSION, status="trained",
                    trained_at=datetime.now(timezone.utc).isoformat(), reproduce_command="python -m app.ai.log_detector.train")
        REPORT.write_text(json.dumps(done, indent=2), encoding="utf-8")
    return done


if __name__ == "__main__":
    train_log_detector(sys.argv[1:] or None)
