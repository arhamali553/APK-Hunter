"""
SHA-256-keyed scan result cache.

Cache keys are composed of:
  - APK SHA-256 digest (file identity)
  - Scan mode: "quick" | "standard" | "deep"
  - Analyzer version (bumped when analyzer logic changes)
  - Rule version (bumped when security rules change)

Cache storage: JSON files in <project_root>/results/cache/

Design decisions:
  - No external database required for local caching.
  - SQLite was considered but JSON files are simpler and human-readable.
  - Each cached result is one file. No shared state between processes.
  - Corrupted cache files are silently evicted and not fatal.
  - Quick Scan results are NEVER promoted to Standard/Deep results.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Optional

# Bump these when you change analyzer logic or security rules.
ANALYZER_VERSION = "1.0.0"
RULE_VERSION = "1.0.0"

# Cache directory relative to project root.
_CACHE_SUBDIR = "results" + os.sep + "cache"

# Maximum age of a cached result in seconds (7 days).
_MAX_AGE_SECONDS = 7 * 24 * 3600

# Bounded cache limits (appropriate for 8 GB RAM / modest disk).
MAX_CACHE_ENTRIES = 50
MAX_CACHE_BYTES = 50 * 1024 * 1024
_CACHE_LOCK = threading.Lock()


def _cache_dir() -> Path:
    """Resolve the cache directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    cache = root / "results" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    return cache


def _cache_key(sha256: str, mode: str) -> str:
    """Build a stable file-safe cache key."""
    return f"{sha256[:16]}_{mode}_{ANALYZER_VERSION}_{RULE_VERSION}"


def _cache_path(sha256: str, mode: str) -> Path:
    return _cache_dir() / (_cache_key(sha256, mode) + ".json")


# ------------------------------------------------------------------
# Public API
# ------------------------------------------------------------------

def load_cached_result(sha256: str, mode: str) -> Optional[dict]:
    """
    Return a cached scan result, or None if no valid cache exists.

    Validity checks:
      - File exists and is readable.
      - JSON is well-formed.
      - Stored sha256, mode, analyzer_version, rule_version all match.
      - Result is not older than _MAX_AGE_SECONDS.

    Args:
        sha256: APK SHA-256 hex digest.
        mode:   Scan mode string ("quick", "standard", "deep").

    Returns:
        The previously saved result dict, or None.
    """
    path = _cache_path(sha256, mode)

    if not path.is_file():
        return None

    try:
        raw = path.read_text(encoding="utf-8")
        entry = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        # Corrupted or unreadable — evict silently.
        _safe_remove(path)
        return None

    # Verify all identity fields.
    if (
        entry.get("sha256") != sha256
        or entry.get("mode") != mode
        or entry.get("analyzer_version") != ANALYZER_VERSION
        or entry.get("rule_version") != RULE_VERSION
    ):
        _safe_remove(path)
        return None

    # Check age.
    cached_at = entry.get("cached_at", 0)
    if time.time() - cached_at > _MAX_AGE_SECONDS:
        _safe_remove(path)
        return None

    result = entry.get("result")
    if not isinstance(result, dict):
        _safe_remove(path)
        return None

    return result


def save_cached_result(sha256: str, mode: str, result: dict) -> bool:
    """
    Atomically persist a scan result to the cache and enforce cache bounds.

    CRITICAL: Never cache failed/partial/resource-limited scans as clean/successful.
    Only caches results where success=True and not canceled.
    """
    if not sha256 or not isinstance(result, dict):
        return False

    # Reject canceled scans
    if result.get("canceled"):
        return False

    # Reject failed scans (success=False or missing success field)
    if not result.get("success", False):
        return False

    # Reject scans with error field indicating failure
    if result.get("error"):
        return False

    path = _cache_path(sha256, mode)
    entry = {
        "sha256": sha256,
        "mode": mode,
        "analyzer_version": ANALYZER_VERSION,
        "rule_version": RULE_VERSION,
        "cached_at": time.time(),
        "result": result,
    }

    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with _CACHE_LOCK:
        try:
            tmp_path.write_text(
                json.dumps(entry, indent=2, default=str),
                encoding="utf-8",
            )
            os.replace(tmp_path, path)
            _enforce_cache_bounds()
            return True
        except OSError:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            return False


def _enforce_cache_bounds() -> None:
    """Evict oldest cache files when count or total byte size exceeds limits."""
    cache = _cache_dir()
    entries = []
    for p in cache.glob("*.json"):
        try:
            st = p.stat()
            entries.append((st.st_mtime, st.st_size, p))
        except OSError:
            continue

    # Oldest first
    entries.sort(key=lambda item: item[0])
    total_bytes = sum(item[1] for item in entries)
    while len(entries) > MAX_CACHE_ENTRIES or total_bytes > MAX_CACHE_BYTES:
        if not entries:
            break
        _, sz, oldest = entries.pop(0)
        if _safe_remove(oldest):
            total_bytes = max(0, total_bytes - sz)


def invalidate_cache(sha256: str, mode: str) -> bool:
    """
    Remove a specific cached result.

    Returns True if the file was removed, False if it did not exist.
    """
    path = _cache_path(sha256, mode)
    return _safe_remove(path)


def invalidate_all_cache() -> int:
    """
    Remove all cached results. Returns the count of removed files.
    """
    cache = _cache_dir()
    count = 0
    for f in cache.glob("*.json"):
        if _safe_remove(f):
            count += 1
    return count


def cache_exists(sha256: str, mode: str) -> bool:
    """Quick check: does a valid cache file exist (without loading it)?"""
    return load_cached_result(sha256, mode) is not None


# ------------------------------------------------------------------
# Internal helpers
# ------------------------------------------------------------------

def _safe_remove(path: Path) -> bool:
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False

