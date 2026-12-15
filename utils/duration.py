"""Duration parsing shared by the CLI and the dashboard."""

from __future__ import annotations


def parse_duration(s: str) -> float:
    """Parse ``30``, ``30s``, ``5m``, ``1h`` or ``250ms`` into seconds."""
    if not s or s == "0":
        return 0.0
    value = s.strip().lower()
    try:
        return float(value)
    except ValueError:
        pass
    if value.endswith("ms"):
        return float(value[:-2]) / 1000.0
    if value.endswith("s"):
        return float(value[:-1])
    if value.endswith("m"):
        return float(value[:-1]) * 60.0
    if value.endswith("h"):
        return float(value[:-1]) * 3600.0
    try:
        return float(value)
    except ValueError:
        return 0.0
