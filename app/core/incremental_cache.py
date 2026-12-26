"""
Per-project incremental file-analysis cache for APK Hunter (Phase 7).

Stores per-file SHA-256, size, analyzer/rule version, and deterministic
findings so unchanged files in modified project archives do not need to be
re-analyzed. Deleted or renamed files are automatically excluded because
the current file list drives lookup.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.scan_cache import ANALYZER_VERSION, RULE_VERSION

MAX_INCREMENTAL_PROJECTS = 30
MAX_INCREMENTAL_BYTES = 25 * 1024 * 1024
_INC_LOCK = threading.Lock()


def _inc_dir() -> Path:
    from app.core.app_paths import get_data_root

    root = get_data_root()
    d = root / "results" / "cache" / "incremental"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _project_key(project_name: str) -> str:
    digest = hashlib.sha256(project_name.strip().lower().encode("utf-8")).hexdigest()[:16]
    return f"proj_{digest}.json"


def compute_file_sha256(file_path: str, chunk_size: int = 256 * 1024) -> str:
    """Stream-compute SHA-256 of a file without loading it all into RAM."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_project_index(project_name: str) -> Dict[str, Dict[str, Any]]:
    """Load per-file cache entries for `project_name`, returning {} on missing/corrupt."""
    path = _inc_dir() / _project_key(project_name)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return {}

    if not isinstance(data, dict):
        return {}
    if (
        data.get("analyzer_version") != ANALYZER_VERSION
        or data.get("rule_version") != RULE_VERSION
        or data.get("project_name") != project_name
    ):
        return {}

    files = data.get("files")
    if not isinstance(files, dict):
        return {}
    return files


def lookup_cached_file(
    index: Dict[str, Dict[str, Any]],
    rel_name: str,
    file_sha256: str,
    file_size: int,
) -> Optional[Tuple[List[dict], List[dict]]]:
    """Return (source_findings, backend_findings) if file hash & size match."""
    entry = index.get(rel_name)
    if not isinstance(entry, dict):
        return None
    if entry.get("sha256") != file_sha256 or entry.get("size") != file_size:
        return None
    src = entry.get("source_findings")
    bak = entry.get("backend_findings")
    if not isinstance(src, list) or not isinstance(bak, list):
        return None
    if not all(isinstance(x, dict) for x in src) or not all(isinstance(x, dict) for x in bak):
        return None
    return src, bak


def save_project_index(project_name: str, files_index: Dict[str, Dict[str, Any]]) -> bool:
    """Atomically save per-file index and enforce incremental cache bounds."""
    path = _inc_dir() / _project_key(project_name)
    payload = {
        "project_name": project_name,
        "analyzer_version": ANALYZER_VERSION,
        "rule_version": RULE_VERSION,
        "updated_at": time.time(),
        "files": files_index,
    }
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with _INC_LOCK:
        try:
            tmp_path.write_text(json.dumps(payload, default=str), encoding="utf-8")
            os.replace(tmp_path, path)
            _enforce_incremental_bounds()
            return True
        except OSError:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            return False


def _enforce_incremental_bounds() -> None:
    inc_dir = _inc_dir()
    entries = []
    for p in inc_dir.glob("*.json"):
        try:
            st = p.stat()
            entries.append((st.st_mtime, st.st_size, p))
        except OSError:
            continue
    entries.sort(key=lambda item: item[0])
    total_bytes = sum(item[1] for item in entries)
    while len(entries) > MAX_INCREMENTAL_PROJECTS or total_bytes > MAX_INCREMENTAL_BYTES:
        if not entries:
            break
        _, sz, oldest = entries.pop(0)
        try:
            oldest.unlink(missing_ok=True)
            total_bytes = max(0, total_bytes - sz)
        except OSError:
            break

