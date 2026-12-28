"""Recognise a security log, score every row and sum it up in one answer."""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from math import sqrt
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.ai.log_detector.formats import FAMILY_LABELS, FORMATS, KDD_COLUMNS, detect_format, looks_like_kdd_without_header, to_matrix
from app.ai.log_detector.web import WebAttackDetector, request_target

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "model"
MAX_ROWS = 100_000
_SOURCE_COLUMNS = {"srcip", "sourceip", "srcaddr", "sourceaddress"}
_LINE_IP = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3})\b")


class LogDetectorService:
    def __init__(self, model_dir: Path = DEFAULT_MODEL_DIR) -> None:
        self.model_dir = model_dir
        self.tables: dict[str, dict[str, Any]] = {}
        self.web: WebAttackDetector | None = None
        self.loaded = False
        self.load_error: str | None = None
        self.model_version = "unavailable"

    def load(self) -> bool:
        failed = []
        for fmt in FORMATS:
            try:
                self.tables[fmt] = joblib.load(self.model_dir / f"{fmt}.joblib")
            except Exception as exc:  # a missing format must not take the others down
                failed.append(f"{fmt}: {exc}")
        try:
            self.web = WebAttackDetector(self.model_dir / "web.joblib")
        except Exception as exc:
            failed.append(f"web: {exc}")
        self.loaded = not failed
        self.load_error = "; ".join(failed) or None
        if self.tables:
            self.model_version = next(iter(self.tables.values()))["version"]
        return self.loaded

    # ------------------------------------------------------------ recognising the file

    def _read_table(self, text: str) -> tuple[str, pd.DataFrame] | None:
        first = text.split("\n", 1)[0][:20_000]
        sep = max(",;\t", key=first.count)
        header = next(csv.reader([first], delimiter=sep), [])
        if len(header) < 6:
            return None
        known = {fmt: FORMATS[fmt]["columns"] or self.tables.get(fmt, {}).get("columns", []) for fmt in FORMATS}
        fmt = detect_format(header, known)
        options: dict[str, Any] = {"sep": sep, "nrows": MAX_ROWS + 1, "low_memory": False, "on_bad_lines": "skip"}
        if fmt is None:
            if not looks_like_kdd_without_header(pd.DataFrame(columns=header)):
                return None
            fmt, options["header"] = "nsl_kdd", None
        df = pd.read_csv(io.StringIO(text), **options)
        if options.get("header", 0) is None:
            df.columns = [*KDD_COLUMNS, "label", "difficulty"][: df.shape[1]]
        return (fmt, df) if len(df) else None

    def recognise(self, text: str) -> tuple[str, pd.DataFrame | list[tuple[str, str]]] | None:
        """('format', rows), or None when this is an ordinary text file."""
        try:
            table = self._read_table(text)
        except (ValueError, csv.Error):
            table = None
        if table:
            return table
        lines = [ln for ln in text.splitlines() if ln.strip()][: MAX_ROWS + 1]
        requests = [(ln, target) for ln in lines if (target := request_target(ln[:4000]))]
        return ("web", requests) if requests and len(requests) >= 0.5 * len(lines) else None

    # ------------------------------------------------------------ scoring

    def check(self, text: str) -> dict[str, Any] | None:
        found = self.recognise(text)
        if found is None:
            return None
        fmt, rows = found
        label, unit = (FORMATS[fmt]["label"], FORMATS[fmt]["unit"]) if fmt != "web" else ("Website visits", "request")
        base = {"model_name": "log_detector", "model_version": self.model_version, "format": fmt, "format_label": label, "unit": unit}
        bundle = self.web.bundle if fmt == "web" and self.web else self.tables.get(fmt)
        if bundle is None:
            return {**base, "model_status": "unavailable", "risk_score": None, "evidence": [], "limitations": [self.load_error or "Model not available."]}

        truncated = len(rows) > MAX_ROWS
        rows = rows[:MAX_ROWS]
        if fmt == "web":
            score, kind = self.web.predict([target for _, target in rows])
            sources = [m.group(1) if (m := _LINE_IP.match(line)) else "" for line, _ in rows]
        else:
            x = to_matrix(rows, fmt, bundle["columns"], bundle["categories"])
            if bundle["kind"] == "isolation":
                score, kind = -bundle["model"].score_samples(bundle["scaler"].transform(x)), np.full(len(x), "unusual")
            else:
                p = bundle["model"].predict_proba(x)
                score, kind = 1 - p[:, 0], np.array(bundle["classes"][1:])[p[:, 1:].argmax(axis=1)]
            col = next((c for c in rows.columns if re.sub(r"[^a-z]", "", str(c).lower()) in _SOURCE_COLUMNS), None)
            sources = rows[col].astype(str).tolist() if col is not None else [""] * len(rows)

        flagged = np.flatnonzero(score > bundle["threshold"])
        n, k = len(score), len(flagged)
        risk = overall_score(n, k, bundle["expected_false_alarms"])
        if n == 1 and k == 1 and bundle.get("kind") != "isolation":
            risk = round(max(55.0, 100 * float(score[0])), 1)  # one row: its own probability says more than a count
        if bundle.get("kind") == "isolation":
            risk = min(risk, 70.0)  # unusual is not the same as harmful
        kinds = Counter(kind[flagged].tolist()).most_common()
        from_where = Counter(s for s in (sources[i] for i in flagged) if s).most_common(1)
        source = from_where[0] if from_where and from_where[0][1] >= 0.5 * k else None

        units = unit if n == 1 else f"{unit}s"
        evidence: list[dict[str, str]] = []
        if k == 0:
            evidence.append({"feature": "log_summary", "weight": "low", "observation": f"None of the {n:,} {units} looked like an attack." if n > 1 else f"This {unit} did not look like an attack."})
        else:
            if risk < 50:
                evidence.append({"feature": "log_summary", "weight": "medium", "observation": f"{k:,} of {n:,} {units} looked unusual. This check makes about that many mistakes on normal files, so it may be nothing."})
            # A handful of rows given another name beside thousands of one kind is noise, not a second attack.
            for name, count in [(a, c) for a, c in kinds[:3] if risk >= 50 and c >= 0.03 * k]:
                evidence.append({"feature": "log_finding", "weight": "high", "observation": f"{FAMILY_LABELS[name]}: {count:,} of {n:,} {units}."})
            if source and risk >= 50 and n > 1:
                evidence.append({"feature": "log_source", "weight": "high", "observation": f"{source[1]:,} of them came from {source[0]}."})
        if truncated:
            evidence.append({"feature": "log_truncated", "weight": "medium", "observation": f"Only the first {MAX_ROWS:,} rows were checked."})

        worst = flagged[np.argsort(-score[flagged])][:10]
        return {
            **base, "model_status": "model_backed", "risk_score": risk, "rows_checked": n, "rows_flagged": k,
            "main_finding": kinds[0][0] if kinds else None, "findings": [{"type": a, "label": FAMILY_LABELS[a], "rows": c} for a, c in kinds],
            "top_source": source[0] if source else None, "evidence": evidence, "dataset": bundle["dataset"],
            "examples": [{"row": int(i) + 1, "finding": FAMILY_LABELS[str(kind[i])], "score": round(float(score[i]), 3),
                          "source": sources[i], **({"text": rows[i][1][:200]} if fmt == "web" else {})} for i in worst],
            "limitations": [
                f"Learned from {bundle['dataset']}. Networks and computers that differ from that data give less reliable results.",
                "Finds the kinds of attack it was trained on. A file with no findings is not proof that nothing happened.",
            ],
        }


def overall_score(n: int, flagged: int, false_alarm_rate: float) -> float:
    """Risk for the whole file. A few hits in a big file are expected by chance and must not raise an alarm."""
    if flagged == 0:
        return 5.0
    chance = n * false_alarm_rate + 3 * sqrt(n * false_alarm_rate * (1 - false_alarm_rate))
    if flagged <= chance:
        return 30.0
    clear_case = max(min(20.0, 0.5 * n), 0.05 * n)
    return round(55 + 40 * min(1.0, (flagged - chance) / clear_case), 1)
