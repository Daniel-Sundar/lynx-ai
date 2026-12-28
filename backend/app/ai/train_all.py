"""Unified training orchestrator for all LYNX AI models.

Command:
    python -m app.ai.train_all

Each model trains independently; a failure in one model is captured and reported
without preventing the other models from training. Generates:
  - backend/reports/model_training_report.json
  - backend/reports/model_training_report.md
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.ai.anomaly_detector.evaluate import evaluate_saved_anomaly_model
from app.ai.anomaly_detector.train import train_anomaly_detector
from app.ai.email_detector.evaluate import evaluate_saved_email_model
from app.ai.email_detector.train import train_email_detector
from app.ai.log_detector.evaluate import evaluate_saved_log_model
from app.ai.log_detector.train import train_log_detector
from app.ai.url_detector.evaluate import evaluate_saved_url_model
from app.ai.url_detector.train import train_url_detector

BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = BACKEND_ROOT / "reports"


def _check_hardware() -> dict[str, Any]:
    info: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cuda_available": False,
        "gpu_name": None,
    }
    try:
        import torch
        info["torch_version"] = torch.__version__
        info["cuda_available"] = bool(torch.cuda.is_available())
        if info["cuda_available"]:
            info["gpu_name"] = torch.cuda.get_device_name(0)
            props = torch.cuda.get_device_properties(0)
            info["gpu_vram_mb"] = round(props.total_memory / (1024 * 1024), 1)
    except Exception as exc:
        info["torch_error"] = str(exc)
    return info


def _render_formats(formats: dict[str, Any]) -> list[str]:
    """One block per log format, including how many rows of each kind of attack were caught."""
    lines: list[str] = []
    for fmt, part in formats.items():
        m = part["test_metrics"]
        lines += ["", f"### {fmt}", "", f"- **Data:** {part['dataset']}. Rows: `{part['splits']}`",
                  f"- **Test:** accuracy {m['accuracy']}, precision {m['precision']}, recall {m['recall']}, false alarms {m['false_alarm_rate']:.2%} of ordinary rows"]
        lines.append("- **Caught by type:** " + ", ".join(f"{k.replace('_', ' ')} {v['rate']:.0%} of {v['rows']:,}" for k, v in m["caught_by_type"].items()))
        if other := part.get("trained_on_2018_tested_on_2017_network"):
            lines.append(f"- **On a network it never saw:** recall {other['recall']}, false alarms {other['false_alarm_rate']:.2%}; "
                         + ", ".join(f"{k.replace('_', ' ')} {v['rate']:.0%}" for k, v in other["caught_by_type"].items()))
        lines += [f"- {text}" for text in part["known_limitations"]]
    return [*lines, ""]


def _render_markdown(summary: dict[str, Any]) -> str:
    hw = summary["hardware"]
    lines = [
        "# LYNX AI — Model Training & Evaluation Report",
        "",
        f"- **Generated:** {summary['generated_at']}",
        f"- **Python:** `{hw.get('python')}` | **PyTorch:** `{hw.get('torch_version', 'n/a')}`",
        f"- **Hardware:** {hw.get('gpu_name') or 'CPU'} (CUDA: `{hw.get('cuda_available')}`)",
        "",
        "> **Integrity Notice:** All metrics below are exact outputs produced during this training run. "
        "No accuracy figures are fabricated. Synthetic benchmark evaluations are explicitly labeled.",
        "",
        "## Summary",
        "",
        "| Model | Status | Loaded | Inference Verified | Dataset | Test F1 | Test ROC-AUC |",
        "|---|---|---|---|---|---|---|",
    ]
    for key, entry in summary["models"].items():
        for fmt, part in entry.get("formats", {}).items():
            m = part["test_metrics"]
            lines.append(f"| `{key}: {fmt}` | **trained** | `{entry.get('model_loaded', False)}` | `{entry.get('inference_verified', False)}` | {part['dataset']} | {m['f1']:.4f} | {m['roc_auc']:.4f} |")
        if "formats" in entry:
            continue
        metrics = entry.get("test_metrics") or {}
        f1 = f"{metrics['f1']:.4f}" if isinstance(metrics.get("f1"), (int, float)) else "n/a"
        auc = f"{metrics['roc_auc']:.4f}" if isinstance(metrics.get("roc_auc"), (int, float)) else "n/a"
        dname = entry.get("dataset_name", "n/a")
        if entry.get("is_synthetic_benchmark"):
            dname = f"{dname} *(synthetic)*"
        lines.append(
            f"| `{key}` | **{entry['status']}** | `{entry.get('model_loaded', False)}` | "
            f"`{entry.get('inference_verified', False)}` | {dname} | {f1} | {auc} |"
        )

    lines.append("")
    for key, entry in summary["models"].items():
        lines.extend([f"## {entry.get('display_name', key)}", ""])
        lines.append(f"- **Status:** `{entry['status']}`")
        if entry.get("error"):
            lines.append(f"- **Error:** `{entry['error']}`")
        if "formats" in entry:
            lines.extend(_render_formats(entry["formats"]))
            continue
        lines.append(f"- **Artifact Path:** `{entry.get('artifact_path', 'n/a')}`")
        lines.append(f"- **Dataset Source:** {entry.get('dataset_source', 'n/a')}")
        lines.append(f"- **Dataset License:** {entry.get('dataset_license', 'n/a')}")
        lines.append(f"- **Clean Rows Used:** {entry.get('clean_rows_used', 'n/a')}")
        lines.append(f"- **Splits:** `{entry.get('splits')}`")
        lines.append(f"- **Class Distribution:** `{entry.get('class_distribution')}`")
        if entry.get("label_mapping_note"):
            lines.append(f"- **Label Mapping Verification:** {entry['label_mapping_note']}")
        if entry.get("training_configuration"):
            lines.append(f"- **Training Config:** `{json.dumps(entry['training_configuration'])}`")
        if entry.get("test_metrics"):
            tm = entry["test_metrics"]
            lines.append(
                f"- **Test Metrics:** Accuracy=`{tm.get('accuracy')}`, Precision=`{tm.get('precision')}`, "
                f"Recall=`{tm.get('recall')}`, F1=`{tm.get('f1')}`, ROC-AUC=`{tm.get('roc_auc')}`"
            )
            lines.append(f"- **Confusion Matrix `[[TN, FP], [FN, TP]]`:** `{tm.get('confusion_matrix')}`")
        if entry.get("ablation_without_is_https") and isinstance(entry["ablation_without_is_https"].get("f1"), (int, float)):
            ab = entry["ablation_without_is_https"]
            lines.append(
                f"- **Bias Ablation (without `is_https`):** F1=`{ab.get('f1')}`, ROC-AUC=`{ab.get('roc_auc')}`"
            )
        elif entry.get("ablation_without_is_https") and entry["ablation_without_is_https"].get("note"):
            lines.append(f"- **Dataset Bias Mitigation:** {entry['ablation_without_is_https']['note']}")
        if entry.get("held_out_breakdown"):
            lines.append("- **On websites never seen in training** (share flagged):")
            for name, rates in entry["held_out_breakdown"].items():
                lines.append(f"  - {name.replace('_', ' ')}: " + ", ".join(f"{k.replace('_', ' ')} {v:.1%}" for k, v in rates.items()))
        if entry.get("test_by_source"):
            before = (entry.get("previous_version_on_same_test") or {}).get("by_source", {})
            lines.append("- **By email source** (previous version in brackets):")
            for source, rows in entry["test_by_source"].items():
                for key2, row in rows.items():
                    old = before.get(source, {}).get(key2, {}).get("rate")
                    lines.append(
                        f"  - {source}, {key2.replace('_', ' ')}: {row['rate']:.1%} of {row['emails']}"
                        + (f" ({old:.1%})" if old is not None else "")
                    )
        if entry.get("known_limitations"):
            lines.append("- **Known Limitations:**")
            for lim in entry["known_limitations"]:
                lines.append(f"  - {lim}")
        if entry.get("reproduce_command"):
            lines.append(f"- **Reproduce:** `{entry['reproduce_command']}`")
        lines.append("")

    return "\n".join(lines)


def run_all(
    skip_email: bool = False,
    email_epochs: int = 2,
) -> dict[str, Any]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    hw = _check_hardware()
    results: dict[str, Any] = {}

    jobs = [
        ("url_detector", lambda: train_url_detector(), evaluate_saved_url_model),
        ("anomaly_detector", lambda: train_anomaly_detector(), evaluate_saved_anomaly_model),
        ("log_detector", lambda: train_log_detector(), evaluate_saved_log_model),
    ]
    if not skip_email:
        jobs.append(
            (
                "email_detector",
                lambda: train_email_detector(epochs=email_epochs),
                evaluate_saved_email_model,
            )
        )

    for key, train_fn, eval_fn in jobs:
        print(f"\n==================== TRAINING: {key} ====================")
        try:
            rep = train_fn()
            ev = eval_fn()
            rep["model_loaded"] = bool(ev.get("model_loaded"))
            rep["inference_verified"] = bool(
                ev.get("model_loaded")
                and all(s.get("prediction") != "model_unavailable" for s in ev.get("smoke_tests", []))
            )
            rep["smoke_tests"] = ev.get("smoke_tests", [])
            results[key] = rep
        except Exception as exc:
            print(f"[train_all] ERROR training {key}: {exc}")
            traceback.print_exc()
            results[key] = {
                "model_name": key,
                "display_name": key,
                "status": "failed",
                "model_loaded": False,
                "inference_verified": False,
                "error": str(exc),
                "reproduce_command": f"python -m app.ai.{key}.train",
            }

    if skip_email:
        results["email_detector"] = {
            "model_name": "email_detector",
            "display_name": "DistilBERT Phishing Email Detector",
            "status": "not_started",
            "model_loaded": False,
            "inference_verified": False,
            "reproduce_command": "python -m app.ai.email_detector.train",
        }

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hardware": hw,
        "models": results,
    }
    (REPORTS_DIR / "model_training_report.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    (REPORTS_DIR / "model_training_report.md").write_text(
        _render_markdown(summary), encoding="utf-8"
    )
    print(f"\n[train_all] Saved reports to {REPORTS_DIR / 'model_training_report.md'}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Train all LYNX AI models")
    parser.add_argument("--skip-email", action="store_true")
    parser.add_argument("--email-epochs", type=int, default=2)
    args = parser.parse_args()
    run_all(
        skip_email=args.skip_email,
        email_epochs=args.email_epochs,
    )


if __name__ == "__main__":
    main()
