"""Read the Kaggle archives in datasets/kaggle and write compact training tables.

    python -m app.ai.log_detector.prepare

Archives are read without unpacking them. Every table keeps the block of neighbouring rows a row came
from, so that training and test data never share a burst of near-identical traffic.
"""

from __future__ import annotations

import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from app.ai.log_detector.formats import FORMATS, to_matrix

BACKEND_ROOT = Path(__file__).resolve().parents[3]
RAW = BACKEND_ROOT / "datasets" / "kaggle"
OUT = BACKEND_ROOT / "datasets" / "logs"
SOURCES = {
    "cic2017": "chethuhn/network-intrusion-dataset", "improved": "ernie55ernie/improved-cicids2017-and-csecicids2018",
    "iot": "mdabdulalemo/cic-iot-dataset2023-updated-2024-10-08",
}
CHUNK = 50_000
BENIGN_PER_CHUNK, ATTACK_PER_CHUNK = 1_500, 1_500


def archive(ref: str) -> Path:
    return RAW / f"{ref.replace('/', '_')}.zip"


def cic_family(label: str) -> str | None:
    s = label.lower()
    if s.startswith("benign"):
        return "normal"
    if "attempted" in s:  # the attack had no effect on the traffic; the dataset authors advise leaving these out
        return None
    for word, fam in (("ddos", "ddos"), ("web", "web"), ("sql", "web"), ("xss", "web"), ("dos", "dos"), ("heartbleed", "intrusion"), ("bot", "botnet"),
                      ("portscan", "scan"), ("nmap", "scan"), ("patator", "brute_force"), ("brute", "brute_force"), ("infiltration", "intrusion")):
        if word in s:
            return fam
    raise ValueError(f"Unknown label {label!r}")


def iot_family(folder: str) -> str:
    s = folder.lower()
    for word, fam in (("benign", "normal"), ("ddos", "ddos"), ("dos-", "dos"), ("mirai", "botnet"), ("recon", "scan"), ("vulnerability", "scan"),
                      ("spoof", "spoofing"), ("dictionary", "brute_force"), ("backdoor", "intrusion")):
        if word in s:
            return fam
    return "web"  # XSS, SqlInjection, CommandInjection, Uploading_Attack, BrowserHijacking


def _read(job: tuple[str, str, str]) -> tuple[str, dict[str, int]]:
    """One CSV inside an archive -> sampled rows as .npz."""
    kind, source, name = job
    fmt = "iot_flow" if source == "iot" else "cic_flow"
    columns = FORMATS[fmt]["columns"]
    rng = np.random.default_rng(42)
    xs, fams, blocks = [], [], []
    with zipfile.ZipFile(archive(SOURCES[source])) as zf, zf.open(name) as fh:
        for n, df in enumerate(pd.read_csv(fh, chunksize=CHUNK, encoding="latin1", low_memory=False)):
            if source == "iot":
                fam = pd.Series(iot_family(name.split("/")[-2]), index=df.index)
            else:
                raw = df[next(c for c in df.columns if c.strip() == "Label")].astype(str)
                fam = raw.map({u: cic_family(u) if u != "nan" else None for u in raw.unique()})
            keep = []
            for f, rows in fam.dropna().groupby(fam):
                cap = BENIGN_PER_CHUNK * (4 if source == "iot" else 1) if f == "normal" else ATTACK_PER_CHUNK * (4 if f in ("web", "scan", "brute_force", "intrusion", "spoofing") else 1)
                pos = df.index.get_indexer(rows.index)
                keep.append(pos if len(pos) <= cap else rng.choice(pos, cap, replace=False))
            if not keep:
                continue
            pos = np.sort(np.concatenate(keep))
            xs.append(to_matrix(df.iloc[pos], fmt, columns))
            fams.append(fam.iloc[pos].to_numpy(dtype=str))
            blocks.append([f"{name}:{n}:{p // 2500}" for p in pos])
    x, y = np.concatenate(xs), np.concatenate(fams)
    out = OUT / f"{source}__{name.replace('/', '_')}.npz"
    np.savez(out, x=x, y=y, block=np.concatenate(blocks), source=kind)
    return name, dict(zip(*[a.tolist() for a in np.unique(y, return_counts=True)]))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    jobs = []
    for source, ref in SOURCES.items():
        for info in zipfile.ZipFile(archive(ref)).infolist():
            if not info.filename.endswith(".csv") or "/MERGED" in info.filename.upper():
                continue
            kind = source if source != "improved" else ("improved2017" if "2017" in info.filename.split("/")[0] else "improved2018")
            jobs.append((info.file_size, (kind, source, info.filename)))
    jobs = [j for _, j in sorted(jobs, reverse=True) if not (OUT / f"{j[1]}__{j[2].replace('/', '_')}.npz").exists()]
    print(f"{len(jobs)} files to read", flush=True)
    with ProcessPoolExecutor(4) as pool:
        for name, counts in pool.map(_read, jobs):
            print(name, counts, flush=True)


if __name__ == "__main__":
    sys.exit(main())
