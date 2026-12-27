"""Check Python packages, GPU/CUDA support, datasets, and trained model artifacts."""

from __future__ import annotations

import importlib
import json
import platform
import sys
from pathlib import Path

REQUIRED_PACKAGES = [
    "fastapi", "uvicorn", "pydantic", "sqlalchemy", "alembic", "jose", "argon2",
    "httpx", "reportlab", "numpy", "pandas", "sklearn", "xgboost", "joblib",
    "scipy", "imblearn", "matplotlib", "seaborn", "shap", "tqdm", "torch",
    "transformers", "datasets", "accelerate", "evaluate", "tokenizers",
]

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def check_environment() -> dict:
    packages = {}
    for pkg in REQUIRED_PACKAGES:
        try:
            mod = importlib.import_module(pkg)
            packages[pkg] = {"installed": True, "version": getattr(mod, "__version__", "unknown")}
        except Exception as exc:
            packages[pkg] = {"installed": False, "error": str(exc)}

    gpu_info = {"cuda_available": False, "device_name": None, "vram_mb": None}
    try:
        import torch
        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            gpu_info = {
                "cuda_available": True,
                "device_name": props.name,
                "vram_mb": round(props.total_memory / (1024 * 1024), 1),
                "torch_version": torch.__version__,
            }
        else:
            gpu_info["torch_version"] = torch.__version__
    except Exception as exc:
        gpu_info["error"] = str(exc)

    artifacts = {
        "url_detector": (BACKEND_ROOT / "app" / "ai" / "url_detector" / "model" / "url_detector.joblib").exists(),
        "email_detector": (BACKEND_ROOT / "app" / "ai" / "email_detector" / "model" / "config.json").exists(),
        "anomaly_detector": (BACKEND_ROOT / "app" / "ai" / "anomaly_detector" / "model" / "anomaly_detector.joblib").exists(),
    }

    return {
        "python_version": sys.version,
        "platform": platform.platform(),
        "missing_packages": [k for k, v in packages.items() if not v["installed"]],
        "packages": packages,
        "gpu": gpu_info,
        "artifacts_present": artifacts,
    }


if __name__ == "__main__":
    print(json.dumps(check_environment(), indent=2))
