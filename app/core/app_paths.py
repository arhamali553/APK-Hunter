"""Runtime resource and writable data path resolution for dev and PyInstaller builds."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running from a PyInstaller-frozen executable."""
    return bool(getattr(sys, "frozen", False))


def get_resource_root() -> Path:
    """Return the read-only application bundle/source root."""
    if is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[2]


def get_data_root() -> Path:
    """Return the writable root directory for runtime `results/` data.

    - In development mode (`not sys.frozen`), preserves `<repo_root>` so
      existing workflows and tests are unchanged.
    - In frozen EXE mode, stores writable data outside the bundle (under
      `%LOCALAPPDATA%/APK-Hunter`, or `APK_HUNTER_DATA_DIR` if set) so no
      write permission is needed inside `Program Files` or `_internal`.
    """
    if is_frozen():
        override = os.environ.get("APK_HUNTER_DATA_DIR", "").strip()
        if override:
            root = Path(override)
        else:
            local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
            base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
            root = base / "APK-Hunter"
        root.mkdir(parents=True, exist_ok=True)
        return root
    return Path(__file__).resolve().parents[2]

