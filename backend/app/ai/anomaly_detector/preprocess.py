"""Documented behavioral event schema and numerical feature extraction.

Authorized activity logs only. No covert telemetry or unauthorized access.
"""

from __future__ import annotations

import math
from typing import Any

BEHAVIOR_FEATURE_NAMES: list[str] = [
    "failed_login_count",
    "hour_sin",
    "hour_cos",
    "off_hours_distance",
    "session_duration_minutes",
    "access_frequency_per_hour",
    "unique_resources_accessed",
    "bytes_transferred_mb",
]

RAW_EVENT_FIELDS = [
    "failed_login_count",
    "hour_of_day",
    "session_duration_minutes",
    "access_frequency_per_hour",
    "unique_resources_accessed",
    "bytes_transferred_mb",
]


def extract_behavior_features(event: dict[str, Any]) -> dict[str, float]:
    """Transform a single authorized behavioral event dict into numeric model features."""
    failed = max(0.0, float(event.get("failed_login_count", 0.0)))
    hour = float(event.get("hour_of_day", 12.0)) % 24.0
    duration = max(0.0, float(event.get("session_duration_minutes", 30.0)))
    freq = max(0.0, float(event.get("access_frequency_per_hour", 10.0)))
    uniq = max(0.0, float(event.get("unique_resources_accessed", 3.0)))
    mb = max(0.0, float(event.get("bytes_transferred_mb", 2.0)))

    angle = 2.0 * math.pi * (hour / 24.0)
    # Distance in hours from midpoint of typical work shift (13:00)
    raw_dist = abs(hour - 13.0)
    off_hours_dist = min(raw_dist, 24.0 - raw_dist)

    return {
        "failed_login_count": failed,
        "hour_sin": round(math.sin(angle), 6),
        "hour_cos": round(math.cos(angle), 6),
        "off_hours_distance": round(off_hours_dist, 4),
        "session_duration_minutes": duration,
        "access_frequency_per_hour": freq,
        "unique_resources_accessed": uniq,
        "bytes_transferred_mb": mb,
    }


def behavior_to_vector(features: dict[str, float]) -> list[float]:
    return [float(features.get(name, 0.0)) for name in BEHAVIOR_FEATURE_NAMES]
