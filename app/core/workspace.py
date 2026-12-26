"""
Workspace management for APK Hunter (Phase 9 — Milestone 1).

Organizes security analysis projects into named workspaces with project
associations. Workspaces are logical view filters over the global scan
history; they do not move or duplicate scan-history records.

Persistence: <project_root>/results/workspaces/workspaces.json
- Atomic writes via temp file + os.replace
- Schema versioning for backward compatibility
- Corruption recovery (returns safe defaults)
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

_WORKSPACES_FILENAME = "workspaces.json"
_WORKSPACE_DIR_NAME = "workspaces"
_SCHEMA_VERSION = 1

_WS_LOCK = threading.Lock()


def _workspace_dir() -> Path:
    """Resolve the workspace storage directory, creating it if absent."""
    from app.core.app_paths import get_data_root

    root = get_data_root()
    ws_dir = root / "results" / _WORKSPACE_DIR_NAME
    ws_dir.mkdir(parents=True, exist_ok=True)
    return ws_dir


def _workspace_path() -> Path:
    return _workspace_dir() / _WORKSPACES_FILENAME


def _generate_workspace_id() -> str:
    """Generate a stable unique workspace ID."""
    return f"ws_{uuid.uuid4().hex[:12]}"


def _validate_workspace_name(name: str) -> tuple[bool, str]:
    """Validate a workspace name.

    Returns:
        (is_valid, error_message)
    """
    if not name or not name.strip():
        return False, "Workspace name cannot be empty"
    stripped = name.strip()
    if len(stripped) > 100:
        return False, "Workspace name cannot exceed 100 characters"
    # Allow most characters but prevent problematic ones
    if any(c in stripped for c in ('\n', '\r', '\t', '\0')):
        return False, "Workspace name cannot contain control characters"
    return True, ""


def _validate_workspace_id(workspace_id: str) -> bool:
    """Validate a workspace ID format."""
    return isinstance(workspace_id, str) and workspace_id.startswith("ws_") and len(workspace_id) > 3


def _sanitize_for_json(obj: Any) -> Any:
    """Recursively sanitize object for JSON serialization."""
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


# ---------------------------------------------------------------------------
# Core data structures
# ---------------------------------------------------------------------------


class Workspace:
    """Immutable-like workspace data container."""

    def __init__(
        self,
        workspace_id: str,
        name: str,
        description: str = "",
        created_at: Optional[str] = None,
        updated_at: Optional[str] = None,
        project_ids: Optional[List[str]] = None,
        settings_override: Optional[Dict[str, Any]] = None,
    ):
        self.id = workspace_id
        self.name = name.strip()
        self.description = description.strip() if description else ""
        self.created_at = created_at or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        self.updated_at = updated_at or self.created_at
        self.project_ids = list(project_ids or [])
        self.settings_override = dict(settings_override or {})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "project_ids": self.project_ids,
            "settings_override": self.settings_override,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Workspace":
        return cls(
            workspace_id=str(data.get("id", "")),
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            created_at=data.get("created_at"),
            updated_at=data.get("updated_at"),
            project_ids=data.get("project_ids"),
            settings_override=data.get("settings_override"),
        )


# ---------------------------------------------------------------------------
# Persistence layer
# ---------------------------------------------------------------------------


def _default_workspaces_state() -> Dict[str, Any]:
    """Return the default empty workspaces state."""
    return {
        "version": _SCHEMA_VERSION,
        "active_workspace_id": None,
        "workspaces": [],
    }


def load_workspaces() -> Dict[str, Any]:
    """Load the complete workspaces state from disk.

    Returns a dict with keys: version, active_workspace_id, workspaces.
    Never raises; returns default state on missing/corrupted file.
    """
    path = _workspace_path()
    if not path.is_file():
        return _default_workspaces_state()

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        # Corrupted or unreadable — return defaults, don't delete user file
        return _default_workspaces_state()

    if not isinstance(data, dict):
        return _default_workspaces_state()

    # Validate and migrate if needed
    version = int(data.get("version", 0) or 0)
    if version < _SCHEMA_VERSION:
        # Future: add migration logic here
        pass

    active_id = data.get("active_workspace_id")
    if active_id is not None and not _validate_workspace_id(active_id):
        active_id = None

    workspaces_raw = data.get("workspaces")
    if not isinstance(workspaces_raw, list):
        workspaces_raw = []

    valid_workspaces = []
    for ws_data in workspaces_raw:
        if not isinstance(ws_data, dict):
            continue
        ws_id = str(ws_data.get("id", ""))
        name = str(ws_data.get("name", ""))
        if not _validate_workspace_id(ws_id) or not name.strip():
            continue
        # Normalize fields
        valid_workspaces.append({
            "id": ws_id,
            "name": name.strip(),
            "description": str(ws_data.get("description", "")).strip(),
            "created_at": str(ws_data.get("created_at", "")),
            "updated_at": str(ws_data.get("updated_at", "")),
            "project_ids": [str(p) for p in (ws_data.get("project_ids") or []) if isinstance(p, str)],
            "settings_override": ws_data.get("settings_override") if isinstance(ws_data.get("settings_override"), dict) else {},
        })

    return {
        "version": _SCHEMA_VERSION,
        "active_workspace_id": active_id,
        "workspaces": valid_workspaces,
    }


def save_workspaces(state: Dict[str, Any]) -> bool:
    """Atomically persist the workspaces state.

    Args:
        state: Dict with keys version, active_workspace_id, workspaces

    Returns:
        True on success, False on write failure (non-fatal).
    """
    path = _workspace_path()
    payload = _sanitize_for_json(state)

    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with _WS_LOCK:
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


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def list_workspaces() -> List[Workspace]:
    """Return all workspaces sorted by name (case-insensitive)."""
    state = load_workspaces()
    workspaces = [Workspace.from_dict(ws) for ws in state.get("workspaces", [])]
    workspaces.sort(key=lambda w: w.name.lower())
    return workspaces


def get_workspace(workspace_id: str) -> Optional[Workspace]:
    """Retrieve a workspace by its stable ID."""
    if not _validate_workspace_id(workspace_id):
        return None
    state = load_workspaces()
    for ws_data in state.get("workspaces", []):
        if ws_data.get("id") == workspace_id:
            return Workspace.from_dict(ws_data)
    return None


def get_active_workspace() -> Optional[Workspace]:
    """Return the currently active workspace, or None if none selected."""
    state = load_workspaces()
    active_id = state.get("active_workspace_id")
    if not active_id:
        return None
    return get_workspace(active_id)


def set_active_workspace(workspace_id: Optional[str]) -> bool:
    """Set the active workspace by ID.

    Pass None to clear the active workspace (reverts to 'All Projects' view).
    """
    state = load_workspaces()
    if workspace_id is None:
        state["active_workspace_id"] = None
        return save_workspaces(state)

    if not _validate_workspace_id(workspace_id):
        return False

    # Verify workspace exists
    found = any(ws.get("id") == workspace_id for ws in state.get("workspaces", []))
    if not found:
        return False

    state["active_workspace_id"] = workspace_id
    return save_workspaces(state)


def create_workspace(name: str, description: str = "") -> Optional[Workspace]:
    """Create a new workspace.

    Args:
        name: Workspace name (validated, must be unique).
        description: Optional description.

    Returns:
        The created Workspace object, or None if validation failed or name exists.
    """
    valid, error = _validate_workspace_name(name)
    if not valid:
        raise ValueError(error)

    state = load_workspaces()

    # Check for duplicate name (case-insensitive)
    normalized_name = name.strip().lower()
    for ws in state.get("workspaces", []):
        if ws.get("name", "").lower() == normalized_name:
            raise ValueError(f"Workspace with name '{name}' already exists")

    workspace_id = _generate_workspace_id()
    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())

    new_ws = {
        "id": workspace_id,
        "name": name.strip(),
        "description": description.strip() if description else "",
        "created_at": now,
        "updated_at": now,
        "project_ids": [],
        "settings_override": {},
    }

    state["workspaces"].append(new_ws)
    # If this is the first workspace, make it active
    if state.get("active_workspace_id") is None:
        state["active_workspace_id"] = workspace_id

    if save_workspaces(state):
        return Workspace.from_dict(new_ws)
    return None


def rename_workspace(workspace_id: str, new_name: str) -> bool:
    """Rename an existing workspace.

    Args:
        workspace_id: Stable ID of the workspace to rename.
        new_name: New name (validated, must be unique).

    Returns:
        True on success, False if workspace not found or name conflict.
    """
    valid, error = _validate_workspace_name(new_name)
    if not valid:
        raise ValueError(error)

    state = load_workspaces()
    normalized_new = new_name.strip().lower()

    # Check for name conflict (excluding self)
    for ws in state.get("workspaces", []):
        if ws.get("id") != workspace_id and ws.get("name", "").lower() == normalized_new:
            raise ValueError(f"Workspace with name '{new_name}' already exists")

    found = False
    for ws in state.get("workspaces", []):
        if ws.get("id") == workspace_id:
            ws["name"] = new_name.strip()
            ws["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            found = True
            break

    if not found:
        return False

    return save_workspaces(state)


def delete_workspace(workspace_id: str) -> bool:
    """Delete a workspace.

    Args:
        workspace_id: Stable ID of the workspace to delete.

    Returns:
        True if workspace was deleted, False if not found.

    Note: This does NOT delete any scan history or project data.
    Projects associated with the workspace are simply unassigned.
    """
    if not _validate_workspace_id(workspace_id):
        return False

    state = load_workspaces()
    original_count = len(state.get("workspaces", []))
    state["workspaces"] = [
        ws for ws in state.get("workspaces", [])
        if ws.get("id") != workspace_id
    ]

    if len(state["workspaces"]) == original_count:
        return False  # Not found

    # Clear active workspace if it was the deleted one
    if state.get("active_workspace_id") == workspace_id:
        state["active_workspace_id"] = None

    return save_workspaces(state)


def assign_project_to_workspace(workspace_id: str, project_identity: str) -> bool:
    """Associate a project (by its project_identity) with a workspace.

    Args:
        workspace_id: Stable ID of the workspace.
        project_identity: The project identity string (e.g., "apk:com.example.app"
                          or "project:zip:myproject.zip") as computed by
                          scan_history._compute_project_identity().

    Returns:
        True on success, False if workspace not found.
    """
    if not _validate_workspace_id(workspace_id):
        return False
    if not project_identity or not project_identity.strip():
        return False

    state = load_workspaces()
    found = False
    for ws in state.get("workspaces", []):
        if ws.get("id") == workspace_id:
            project_ids = ws.setdefault("project_ids", [])
            if project_identity not in project_ids:
                project_ids.append(project_identity)
            ws["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            found = True
            break

    if not found:
        return False

    return save_workspaces(state)


def unassign_project_from_workspace(workspace_id: str, project_identity: str) -> bool:
    """Remove a project association from a workspace.

    Args:
        workspace_id: Stable ID of the workspace.
        project_identity: The project identity to remove.

    Returns:
        True if project was removed, False if workspace/project not found.
    """
    if not _validate_workspace_id(workspace_id):
        return False

    state = load_workspaces()
    found = False
    for ws in state.get("workspaces", []):
        if ws.get("id") == workspace_id:
            project_ids = ws.get("project_ids", [])
            if project_identity in project_ids:
                project_ids.remove(project_identity)
                ws["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
                found = True
            break

    if not found:
        return False

    return save_workspaces(state)


def get_workspace_projects(workspace_id: str) -> List[str]:
    """Return the list of project_identity strings assigned to a workspace."""
    ws = get_workspace(workspace_id)
    if not ws:
        return []
    return list(ws.project_ids)


def get_workspaces_for_project(project_identity: str) -> List[Workspace]:
    """Return all workspaces that contain the given project."""
    if not project_identity:
        return []
    state = load_workspaces()
    result = []
    for ws_data in state.get("workspaces", []):
        if project_identity in ws_data.get("project_ids", []):
            result.append(Workspace.from_dict(ws_data))
    result.sort(key=lambda w: w.name.lower())
    return result


def get_workspace_settings_override(workspace_id: str) -> Dict[str, Any]:
    """Return the settings override dict for a workspace (empty dict if none)."""
    ws = get_workspace(workspace_id)
    if not ws:
        return {}
    return dict(ws.settings_override or {})


def set_workspace_settings_override(workspace_id: str, overrides: Dict[str, Any]) -> bool:
    """Update the settings override for a workspace.

    Args:
        workspace_id: Stable ID of the workspace.
        overrides: Dict of setting key/value pairs (e.g., {"history_retention": 100}).

    Returns:
        True on success, False if workspace not found.
    """
    if not _validate_workspace_id(workspace_id):
        return False

    state = load_workspaces()
    found = False
    for ws in state.get("workspaces", []):
        if ws.get("id") == workspace_id:
            ws["settings_override"] = _sanitize_for_json(overrides) if isinstance(overrides, dict) else {}
            ws["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            found = True
            break

    if not found:
        return False

    return save_workspaces(state)


# ---------------------------------------------------------------------------
# Utility: Filter scan history by workspace
# ---------------------------------------------------------------------------


def filter_history_by_workspace(
    history: List[Dict[str, Any]],
    workspace_id: Optional[str]
) -> List[Dict[str, Any]]:
    """Filter scan history records to only those belonging to the workspace.

    If workspace_id is None, returns all records (All Projects view).

    Args:
        history: List of scan history records from scan_history.load_scan_history()
        workspace_id: Stable workspace ID, or None for no filtering.

    Returns:
        Filtered list of history records.
    """
    if workspace_id is None:
        return list(history)

    ws = get_workspace(workspace_id)
    if not ws:
        return []

    project_ids = set(ws.project_ids)
    if not project_ids:
        return []

    filtered = []
    for record in history:
        proj_id = record.get("project_identity")
        if proj_id and proj_id in project_ids:
            filtered.append(record)
    return filtered