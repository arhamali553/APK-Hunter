"""
Persistent false-positive status storage for APK Hunter.

Stores false-positive markings keyed by deterministic finding ID.
Survives application restarts and rescans since finding IDs are deterministic.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Dict, Optional, Set


# Storage file in project root/results/false_positives.json
_STORE_SUBDIR = "results" + os.sep + "false_positives"
_STORE_FILENAME = "false_positives.json"

# In-memory cache to avoid repeated disk reads during table painting
_CACHE_PATH: Optional[Path] = None
_CACHE_MTIME: Optional[float] = None
_CACHE_IDS: Optional[Set[str]] = None


def _store_dir() -> Path:
    """Resolve the storage directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    store = root / "results" / "false_positives"
    store.mkdir(parents=True, exist_ok=True)
    return store


def _store_path() -> Path:
    return _store_dir() / _STORE_FILENAME


def _invalidate_cache() -> None:
    global _CACHE_PATH, _CACHE_MTIME, _CACHE_IDS
    _CACHE_PATH = None
    _CACHE_MTIME = None
    _CACHE_IDS = None


def load_false_positive_ids() -> Set[str]:
    """
    Load the set of finding IDs marked as false positive.

    Returns:
        Set of finding ID strings (e.g., {"SRC-ABC123", "BAK-DEF456"}).
    """
    global _CACHE_PATH, _CACHE_MTIME, _CACHE_IDS
    path = _store_path()

    if not path.is_file():
        _CACHE_PATH = path
        _CACHE_MTIME = None
        _CACHE_IDS = set()
        return set()

    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = None

    if (
        _CACHE_IDS is not None
        and _CACHE_PATH == path
        and mtime is not None
        and _CACHE_MTIME == mtime
    ):
        return set(_CACHE_IDS)

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        # Corrupted or unreadable — return empty set and invalidate cache
        _invalidate_cache()
        return set()

    # Validate structure
    ids = data.get("false_positive_ids")
    if not isinstance(ids, list):
        return set()

    # Filter to valid string IDs
    result = {str(fid) for fid in ids if isinstance(fid, str) and fid.strip()}
    _CACHE_PATH = path
    _CACHE_MTIME = mtime
    _CACHE_IDS = set(result)
    return result


def save_false_positive_ids(ids: Set[str]) -> bool:
    """
    Persist the set of finding IDs marked as false positive.

    Args:
        ids: Set of finding ID strings.

    Returns:
        True on success, False if the write failed (non-fatal).
    """
    global _CACHE_PATH, _CACHE_MTIME, _CACHE_IDS
    path = _store_path()
    clean_ids = {str(fid) for fid in ids if isinstance(fid, str) and fid.strip()}

    data = {
        "false_positive_ids": sorted(clean_ids),
        "updated_at": time.time(),
    }

    tmp_path = path.with_suffix(".tmp")
    try:
        tmp_path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_path, path)
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = None
        _CACHE_PATH = path
        _CACHE_MTIME = mtime
        _CACHE_IDS = set(clean_ids)
        return True
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        _invalidate_cache()
        return False


def is_finding_false_positive(finding_id: str) -> bool:
    """Check if a specific finding ID is marked as false positive."""
    fp_ids = load_false_positive_ids()
    return finding_id in fp_ids


def mark_finding_false_positive(finding_id: str, is_fp: bool) -> bool:
    """
    Mark or unmark a finding as false positive.

    Args:
        finding_id: The deterministic finding ID.
        is_fp: True to mark as false positive, False to remove marking.

    Returns:
        True if the store was updated, False on write failure.
    """
    if not finding_id or not finding_id.strip():
        return False

    ids = load_false_positive_ids()
    changed = False

    if is_fp:
        if finding_id not in ids:
            ids.add(finding_id)
            changed = True
    else:
        if finding_id in ids:
            ids.discard(finding_id)
            changed = True

    if changed:
        return save_false_positive_ids(ids)
    return True  # No change needed


def clear_all_false_positives() -> bool:
    """Remove all false-positive markings. Returns True on success."""
    return save_false_positive_ids(set())


def get_false_positive_count() -> int:
    """Return the number of findings marked as false positive."""
    return len(load_false_positive_ids())