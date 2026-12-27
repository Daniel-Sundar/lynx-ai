"""Verify and bootstrap the LYNX AI Python environment and directory structure."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    for rel in [
        "datasets/url",
        "datasets/email",
        "datasets/anomaly",
        "app/ai/url_detector/model",
        "app/ai/email_detector/model",
        "app/ai/anomaly_detector/model",
        "reports/generated",
        "artifacts",
    ]:
        (BACKEND_ROOT / rel).mkdir(parents=True, exist_ok=True)

    req_file = BACKEND_ROOT / "requirements.txt"
    print(f"[LYNX AI] Python: {sys.executable} ({sys.version.split()[0]})")
    print(f"[LYNX AI] Installing/checking dependencies from {req_file} ...")
    res = subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(req_file)])
    if res.returncode != 0:
        print("[LYNX AI] WARNING: Some packages failed to install. Check output above.")
        return res.returncode

    from check_ai_environment import check_environment
    import json
    info = check_environment()
    print(json.dumps({"missing": info["missing_packages"], "gpu": info["gpu"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
