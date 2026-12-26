"""
Project Metadata Store — Optional governance fields for project identity (Phase 9 — Milestone 7).

Associates metadata (owner, contact, criticality, compliance frameworks, tags) with
stable project_identity strings from scan_history. Uses atomic JSON persistence.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

_METADATA_FILENAME = "project_metadata.json"
_METADATA_DIR_NAME = "project_metadata"
_SCHEMA_VERSION = 1

_META_LOCK = threading.Lock()


def _metadata_dir() -> Path:
    """Resolve the project metadata storage directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    meta_dir = root / "results" / _METADATA_DIR_NAME
    meta_dir.mkdir(parents=True, exist_ok=True)
    return meta_dir


def _metadata_path() -> Path:
    return _metadata_dir() / _METADATA_FILENAME


def _sanitize_for_json(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            cleaned[str(k)] = _sanitize_for_json(v)
        return cleaned
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(item) for item in obj]
    if isinstance(obj, set):
        return [_sanitize_for_json(item) for item in sorted(obj, key=str)]
    return str(obj)


def _default_metadata_state() -> Dict[str, Any]:
    return {
        "version": _SCHEMA_VERSION,
        "projects": {},
    }


def load_project_metadata() -> Dict[str, Any]:
    """Load persisted project metadata state.

    Returns a dict with keys: version, projects.
    Never raises; returns default state on missing/corrupted file.
    """
    path = _metadata_path()
    if not path.is_file():
        return _default_metadata_state()

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return _default_metadata_state()

    if not isinstance(data, dict):
        return _default_metadata_state()

    version = int(data.get("version", 0) or 0)
    if version < _SCHEMA_VERSION:
        # Future: add migration logic here
        pass

    projects_raw = data.get("projects")
    if not isinstance(projects_raw, dict):
        projects_raw = {}

    projects: Dict[str, Dict[str, Any]] = {}
    for proj_id, meta in projects_raw.items():
        if not isinstance(meta, dict):
            continue
        projects[str(proj_id)] = {
            "owner": str(meta.get("owner") or ""),
            "contact": str(meta.get("contact") or ""),
            "business_unit": str(meta.get("business_unit") or ""),
            "criticality": str(meta.get("criticality") or ""),
            "compliance_frameworks": [str(f) for f in (meta.get("compliance_frameworks") or []) if isinstance(f, str)],
            "tags": [str(t) for t in (meta.get("tags") or []) if isinstance(t, str)],
            "updated_at": str(meta.get("updated_at") or ""),
        }

    return {
        "version": _SCHEMA_VERSION,
        "projects": projects,
    }


def save_project_metadata(state: Dict[str, Any]) -> bool:
    """Atomically persist project metadata state."""
    if not isinstance(state, dict):
        return False
    path = _metadata_path()
    payload = _sanitize_for_json(state)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with _META_LOCK:
        try:
            tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp_path, path)
            return True
        except OSError:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            return False


def get_project_metadata(project_identity: str) -> Dict[str, Any]:
    """Return metadata for a project identity (empty dict if none)."""
    if not project_identity:
        return {}
    state = load_project_metadata()
    return state.get("projects", {}).get(project_identity, {})


def set_project_metadata(
    project_identity: str,
    *,
    owner: Optional[str] = None,
    contact: Optional[str] = None,
    business_unit: Optional[str] = None,
    criticality: Optional[str] = None,
    compliance_frameworks: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
) -> bool:
    """Create or update metadata for a project identity.

    Only provided fields are updated; unspecified fields remain unchanged.
    Pass empty string to clear a field.
    """
    if not project_identity:
        return False

    state = load_project_metadata()
    projects = state.setdefault("projects", {})
    meta = projects.get(project_identity, {})

    if owner is not None:
        meta["owner"] = owner.strip()
    if contact is not None:
        meta["contact"] = contact.strip()
    if business_unit is not None:
        meta["business_unit"] = business_unit.strip()
    if criticality is not None:
        meta["criticality"] = criticality.strip()
    if compliance_frameworks is not None:
        meta["compliance_frameworks"] = [f.strip() for f in compliance_frameworks if f and f.strip()]
    if tags is not None:
        meta["tags"] = [t.strip() for t in tags if t and t.strip()]

    meta["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    projects[project_identity] = meta

    return save_project_metadata(state)


def delete_project_metadata(project_identity: str) -> bool:
    """Remove metadata for a project identity."""
    if not project_identity:
        return False
    state = load_project_metadata()
    projects = state.get("projects", {})
    if project_identity not in projects:
        return False
    del projects[project_identity]
    return save_project_metadata(state)


def list_project_metadata() -> Dict[str, Dict[str, Any]]:
    """Return all project metadata keyed by project_identity."""
    state = load_project_metadata()
    return dict(state.get("projects", {}))


def get_projects_for_workspace(workspace_project_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Return metadata for a list of project identities (for workspace dashboard)."""
    if not workspace_project_ids:
        return {}
    state = load_project_metadata()
    projects = state.get("projects", {})
    return {pid: projects[pid] for pid in workspace_project_ids if pid in projects}