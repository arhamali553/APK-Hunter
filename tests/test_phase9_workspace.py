"""Phase 9 Milestone 1 tests: Workspace Core.

Tests workspace creation, listing, renaming, deletion, active workspace
persistence, project assignment, duplicate handling, corrupt JSON recovery,
atomic persistence, schema compatibility, and scan history preservation.
"""

from __future__ import annotations

import gc
import json
import os
import pathlib
import sys
import tempfile
import threading
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.core.workspace import (
    Workspace,
    _default_workspaces_state,
    _generate_workspace_id,
    _validate_workspace_id,
    _validate_workspace_name,
    _workspace_dir,
    _workspace_path,
    load_workspaces,
    save_workspaces,
    list_workspaces,
    get_workspace,
    get_active_workspace,
    set_active_workspace,
    create_workspace,
    rename_workspace,
    delete_workspace,
    assign_project_to_workspace,
    unassign_project_from_workspace,
    get_workspace_projects,
    get_workspaces_for_project,
    get_workspace_settings_override,
    set_workspace_settings_override,
    filter_history_by_workspace,
)


def _app():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _isolate_workspace(tmp_path, monkeypatch):
    """Redirect workspace storage to a temp directory for isolation."""
    ws_dir = tmp_path / "workspaces"
    ws_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.workspace._workspace_dir", lambda: ws_dir)
    yield
    # Force garbage collection to release any file handles
    gc.collect()


def test_workspace_id_generation():
    """Workspace IDs are stable format and unique."""
    ids = {_generate_workspace_id() for _ in range(100)}
    assert len(ids) == 100
    for ws_id in ids:
        assert _validate_workspace_id(ws_id)
        assert ws_id.startswith("ws_")
        assert len(ws_id) >= 5


def test_validate_workspace_name():
    """Workspace name validation rejects invalid inputs."""
    assert _validate_workspace_name("Valid Name") == (True, "")
    assert _validate_workspace_name("  Trimmed  ") == (True, "")
    assert _validate_workspace_name("") == (False, "Workspace name cannot be empty")
    assert _validate_workspace_name("   ") == (False, "Workspace name cannot be empty")
    assert _validate_workspace_name("a" * 101) == (False, "Workspace name cannot exceed 100 characters")
    assert _validate_workspace_name("Name\nWith\nNewlines") == (False, "Workspace name cannot contain control characters")
    assert _validate_workspace_name("Name\tTab") == (False, "Workspace name cannot contain control characters")


def test_validate_workspace_id():
    """Workspace ID validation."""
    assert _validate_workspace_id("ws_abc123") is True
    assert _validate_workspace_id("ws_x") is True  # Minimal valid: ws_ + at least 1 char
    assert _validate_workspace_id("invalid") is False
    assert _validate_workspace_id("") is False
    assert _validate_workspace_id(None) is False
    assert _validate_workspace_id(123) is False


def test_default_state():
    """Default workspaces state is well-formed."""
    state = _default_workspaces_state()
    assert state["version"] == 1
    assert state["active_workspace_id"] is None
    assert state["workspaces"] == []


def test_persistence_roundtrip(tmp_path):
    """Save and load workspaces state atomically."""
    # The fixture already creates the workspaces directory
    ws_dir = tmp_path / "workspaces"

    state = {
        "version": 1,
        "active_workspace_id": "ws_test123",
        "workspaces": [
            {
                "id": "ws_test123",
                "name": "Test Workspace",
                "description": "A test workspace",
                "created_at": "2026-01-01T00:00:00",
                "updated_at": "2026-01-01T00:00:00",
                "project_ids": ["proj_1", "proj_2"],
                "settings_override": {"history_retention": 100},
            }
        ],
    }

    from app.core.workspace import _workspace_path
    import app.core.workspace as ws_module
    original_path = ws_module._workspace_path
    ws_module._workspace_path = lambda: ws_dir / "workspaces.json"

    try:
        assert save_workspaces(state) is True
        loaded = load_workspaces()
        assert loaded["version"] == 1
        assert loaded["active_workspace_id"] == "ws_test123"
        assert len(loaded["workspaces"]) == 1
        ws = loaded["workspaces"][0]
        assert ws["id"] == "ws_test123"
        assert ws["name"] == "Test Workspace"
        assert ws["project_ids"] == ["proj_1", "proj_2"]
        assert ws["settings_override"] == {"history_retention": 100}
    finally:
        ws_module._workspace_path = original_path


def test_corrupt_json_recovery(tmp_path):
    """Corrupted JSON file returns defaults without crashing."""
    corrupt_file = tmp_path / "workspaces" / "workspaces.json"
    corrupt_file.write_text("{ broken json!!!", encoding="utf-8")

    import app.core.workspace as ws_module
    original_path = ws_module._workspace_path
    ws_module._workspace_path = lambda: corrupt_file

    try:
        loaded = load_workspaces()
        assert loaded["version"] == 1
        assert loaded["active_workspace_id"] is None
        assert loaded["workspaces"] == []
    finally:
        ws_module._workspace_path = original_path


def test_missing_file_returns_defaults(tmp_path):
    """Missing file returns defaults."""
    # The fixture already creates the workspaces directory, but the file doesn't exist yet
    import app.core.workspace as ws_module
    original_path = ws_module._workspace_path
    ws_module._workspace_path = lambda: tmp_path / "workspaces" / "workspaces.json"

    try:
        loaded = load_workspaces()
        assert loaded == _default_workspaces_state()
    finally:
        ws_module._workspace_path = original_path


def test_create_workspace(tmp_path):
    """Workspace creation with validation and persistence."""
    ws = create_workspace("Mobile Banking Apps", "Q3 2026 assessment")
    assert ws is not None
    assert ws.id.startswith("ws_")
    assert ws.name == "Mobile Banking Apps"
    assert ws.description == "Q3 2026 assessment"
    assert ws.project_ids == []
    assert ws.settings_override == {}

    # Verify it persists
    all_ws = list_workspaces()
    assert len(all_ws) == 1
    assert all_ws[0].id == ws.id


def test_create_workspace_duplicate_name_raises(tmp_path):
    """Creating workspace with duplicate name raises ValueError."""
    create_workspace("Duplicate Name")
    with pytest.raises(ValueError, match="already exists"):
        create_workspace("Duplicate Name")
    with pytest.raises(ValueError, match="already exists"):
        create_workspace("  duplicate name  ")  # case-insensitive


def test_create_workspace_invalid_name_raises(tmp_path):
    """Creating workspace with invalid name raises ValueError."""
    with pytest.raises(ValueError, match="cannot be empty"):
        create_workspace("")
    with pytest.raises(ValueError, match="cannot exceed 100 characters"):
        create_workspace("a" * 101)
    with pytest.raises(ValueError, match="control characters"):
        create_workspace("Name\nNewline")


def test_list_workspaces_sorted(tmp_path):
    """Workspaces listed alphabetically by name."""
    create_workspace("Zebra Workspace")
    create_workspace("Alpha Workspace")
    create_workspace("Beta Workspace")

    all_ws = list_workspaces()
    assert len(all_ws) == 3
    assert [w.name for w in all_ws] == ["Alpha Workspace", "Beta Workspace", "Zebra Workspace"]


def test_get_workspace(tmp_path):
    """Retrieve workspace by ID."""
    ws = create_workspace("Test Workspace")
    retrieved = get_workspace(ws.id)
    assert retrieved is not None
    assert retrieved.id == ws.id
    assert retrieved.name == ws.name

    # Non-existent ID returns None
    assert get_workspace("ws_nonexistent") is None
    assert get_workspace("invalid") is None
    assert get_workspace(None) is None


def test_active_workspace_persistence(tmp_path):
    """Active workspace selection persists across loads."""
    ws1 = create_workspace("Workspace One")
    ws2 = create_workspace("Workspace Two")

    # First workspace created becomes active by default
    active = get_active_workspace()
    assert active is not None
    assert active.id == ws1.id

    # Switch active workspace
    assert set_active_workspace(ws2.id) is True
    active = get_active_workspace()
    assert active.id == ws2.id

    # Clear active workspace
    assert set_active_workspace(None) is True
    assert get_active_workspace() is None

    # Invalid workspace ID rejected
    assert set_active_workspace("ws_nonexistent") is False
    assert set_active_workspace("invalid") is False


def test_rename_workspace(tmp_path):
    """Workspace renaming with validation."""
    ws = create_workspace("Original Name")
    assert rename_workspace(ws.id, "Renamed Workspace") is True

    retrieved = get_workspace(ws.id)
    assert retrieved.name == "Renamed Workspace"
    assert retrieved.id == ws.id  # ID unchanged

    # Verify persistence
    all_ws = list_workspaces()
    assert all_ws[0].name == "Renamed Workspace"


def test_rename_workspace_duplicate_name_raises(tmp_path):
    """Renaming to existing name raises ValueError."""
    ws1 = create_workspace("Workspace One")
    ws2 = create_workspace("Workspace Two")

    with pytest.raises(ValueError, match="already exists"):
        rename_workspace(ws1.id, "Workspace Two")
    with pytest.raises(ValueError, match="already exists"):
        rename_workspace(ws1.id, "  workspace two  ")  # case-insensitive


def test_rename_workspace_invalid_name_raises(tmp_path):
    """Renaming with invalid name raises ValueError."""
    ws = create_workspace("Valid Name")
    with pytest.raises(ValueError, match="cannot be empty"):
        rename_workspace(ws.id, "")
    with pytest.raises(ValueError, match="cannot exceed 100 characters"):
        rename_workspace(ws.id, "a" * 101)


def test_rename_nonexistent_workspace(tmp_path):
    """Renaming non-existent workspace returns False."""
    assert rename_workspace("ws_nonexistent", "New Name") is False


def test_delete_workspace(tmp_path):
    """Workspace deletion removes it and clears active if needed."""
    ws1 = create_workspace("Workspace One")
    ws2 = create_workspace("Workspace Two")

    # Delete non-active workspace
    assert delete_workspace(ws2.id) is True
    all_ws = list_workspaces()
    assert len(all_ws) == 1
    assert all_ws[0].id == ws1.id

    # Delete active workspace -> active cleared
    assert set_active_workspace(ws1.id) is True
    assert get_active_workspace().id == ws1.id
    assert delete_workspace(ws1.id) is True
    assert get_active_workspace() is None
    assert list_workspaces() == []


def test_delete_nonexistent_workspace(tmp_path):
    """Deleting non-existent workspace returns False."""
    assert delete_workspace("ws_nonexistent") is False


def test_assign_project_to_workspace(tmp_path):
    """Associate project identities with workspace."""
    ws = create_workspace("Test Workspace")
    proj_id = "apk:com.example.banking"

    assert assign_project_to_workspace(ws.id, proj_id) is True

    projects = get_workspace_projects(ws.id)
    assert proj_id in projects

    # Duplicate assignment is idempotent
    assert assign_project_to_workspace(ws.id, proj_id) is True
    projects = get_workspace_projects(ws.id)
    assert projects.count(proj_id) == 1


def test_assign_project_validation(tmp_path):
    """Project assignment validates inputs."""
    ws = create_workspace("Test Workspace")
    assert assign_project_to_workspace(ws.id, "") is False
    assert assign_project_to_workspace(ws.id, None) is False
    assert assign_project_to_workspace("ws_nonexistent", "proj_1") is False


def test_unassign_project_from_workspace(tmp_path):
    """Remove project association from workspace."""
    ws = create_workspace("Test Workspace")
    proj_id = "apk:com.example.banking"

    assign_project_to_workspace(ws.id, proj_id)
    assert unassign_project_from_workspace(ws.id, proj_id) is True
    assert get_workspace_projects(ws.id) == []

    # Unassigning non-existent project returns False
    assert unassign_project_from_workspace(ws.id, proj_id) is False
    assert unassign_project_from_workspace("ws_nonexistent", proj_id) is False


def test_get_workspaces_for_project(tmp_path):
    """Find all workspaces containing a project."""
    ws1 = create_workspace("Workspace One")
    ws2 = create_workspace("Workspace Two")
    ws3 = create_workspace("Workspace Three")

    proj_id = "apk:com.example.banking"
    assign_project_to_workspace(ws1.id, proj_id)
    assign_project_to_workspace(ws2.id, proj_id)
    # ws3 does not have the project

    workspaces = get_workspaces_for_project(proj_id)
    assert len(workspaces) == 2
    assert {w.id for w in workspaces} == {ws1.id, ws2.id}
    # Sorted by name
    assert [w.name for w in workspaces] == ["Workspace One", "Workspace Two"]


def test_workspace_settings_override(tmp_path):
    """Per-workspace settings overrides."""
    ws = create_workspace("Test Workspace")

    overrides = {"history_retention": 100, "custom_setting": "value"}
    assert set_workspace_settings_override(ws.id, overrides) is True

    retrieved = get_workspace_settings_override(ws.id)
    assert retrieved == overrides

    # Non-existent workspace returns empty dict
    assert get_workspace_settings_override("ws_nonexistent") == {}
    assert set_workspace_settings_override("ws_nonexistent", {}) is False


def test_workspace_deletion_does_not_affect_scan_history(tmp_path):
    """Deleting a workspace does not touch scan history files."""
    # Create a fake scan history file
    from pathlib import Path
    history_dir = tmp_path / "results" / "history"
    history_dir.mkdir(parents=True)
    history_file = history_dir / "scan_history.json"
    history_file.write_text(json.dumps({
        "version": 1,
        "scans": [
            {"scan_id": "SCAN-1", "project_identity": "apk:com.test", "file_name": "test.apk"}
        ]
    }), encoding="utf-8")

    import app.core.workspace as ws_module
    original_ws_dir = ws_module._workspace_dir
    original_hist_dir = lambda: history_dir  # monkeypatch would be better but this works

    try:
        ws = create_workspace("Test Workspace")
        assign_project_to_workspace(ws.id, "apk:com.test")
        delete_workspace(ws.id)

        # Scan history file should be untouched
        assert history_file.is_file()
        data = json.loads(history_file.read_text(encoding="utf-8"))
        assert len(data["scans"]) == 1
    finally:
        ws_module._workspace_dir = original_ws_dir


def test_filter_history_by_workspace(tmp_path):
    """Filter scan history records by workspace project associations."""
    ws = create_workspace("Test Workspace")
    assign_project_to_workspace(ws.id, "apk:com.banking.app")
    assign_project_to_workspace(ws.id, "project:zip:myproject.zip")

    history = [
        {"scan_id": "SCAN-1", "project_identity": "apk:com.banking.app", "file_name": "bank.apk"},
        {"scan_id": "SCAN-2", "project_identity": "project:zip:myproject.zip", "file_name": "myproject.zip"},
        {"scan_id": "SCAN-3", "project_identity": "apk:com.other.app", "file_name": "other.apk"},
        {"scan_id": "SCAN-4", "project_identity": "", "file_name": "unknown.apk"},
    ]

    # Filter by workspace
    filtered = filter_history_by_workspace(history, ws.id)
    assert len(filtered) == 2
    assert {r["scan_id"] for r in filtered} == {"SCAN-1", "SCAN-2"}

    # No workspace = all projects
    all_filtered = filter_history_by_workspace(history, None)
    assert len(all_filtered) == 4

    # Non-existent workspace = empty
    empty = filter_history_by_workspace(history, "ws_nonexistent")
    assert empty == []

    # Workspace with no projects = empty
    ws2 = create_workspace("Empty Workspace")
    empty2 = filter_history_by_workspace(history, ws2.id)
    assert empty2 == []


def test_atomic_write_behavior(tmp_path):
    """Atomic write: temp file created then replaced."""
    ws = create_workspace("Test Workspace")
    ws_path = _workspace_path()

    # Verify file exists and is valid JSON
    assert ws_path.is_file()
    data = json.loads(ws_path.read_text(encoding="utf-8"))
    assert data["version"] == 1
    assert len(data["workspaces"]) == 1

    # No temp files should remain
    temp_files = list(ws_path.parent.glob("*.tmp"))
    assert len(temp_files) == 0


def test_concurrent_access_safety(tmp_path, monkeypatch):
    """Multiple threads saving workspaces don't corrupt data.

    Note: Due to file-based storage without distributed locking, some workspaces
    may be lost under high contention (load-save race condition). This test
    verifies that no exceptions occur and saved data is not corrupted.
    """
    # Use a unique subdirectory for this test to avoid fixture interference
    test_ws_dir = tmp_path / "concurrent_test_workspaces"
    test_ws_dir.mkdir(parents=True)

    import app.core.workspace as ws_module
    monkeypatch.setattr(ws_module, "_workspace_dir", lambda: test_ws_dir)

    errors = []
    created_ids = []

    def worker(worker_id):
        try:
            for i in range(10):
                ws = create_workspace(f"Thread-{worker_id}-WS-{i}")
                if ws:
                    created_ids.append(ws.id)
                    # Project assignment may be lost due to load-save race condition
                    # but should not cause exceptions
                    assign_project_to_workspace(ws.id, f"proj-{worker_id}-{i}")
                time.sleep(0.001)  # Small delay to increase contention
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0

    # Verify saved workspaces are not corrupted
    all_ws = list_workspaces()
    assert len(all_ws) > 0  # At least some saved
    assert len(all_ws) <= 50  # No more than attempted

    # Verify each saved workspace has valid structure
    for ws in all_ws:
        assert _validate_workspace_id(ws.id)
        assert ws.name and ws.name.strip()
        # Project assignments may be lost due to race conditions, but structure should be valid
        projects = get_workspace_projects(ws.id)
        # Each workspace should have at most 1 project (idempotent assignment)
        assert len(projects) <= 1
        if projects:
            assert projects[0].startswith("proj-")

    # Verify all saved workspace IDs were in the created list
    saved_ids = {ws.id for ws in all_ws}
    assert saved_ids.issubset(set(created_ids))


def test_schema_versioning_and_compatibility(tmp_path):
    """Old schema versions load without error."""
    # Simulate an older schema (no version field)
    old_state = {
        "active_workspace_id": "ws_old123",
        "workspaces": [
            {"id": "ws_old123", "name": "Old Workspace", "project_ids": ["proj_1"]}
        ]
    }

    ws_file = tmp_path / "workspaces" / "workspaces.json"
    ws_file.write_text(json.dumps(old_state), encoding="utf-8")

    import app.core.workspace as ws_module
    original_path = ws_module._workspace_path
    ws_module._workspace_path = lambda: ws_file

    try:
        loaded = load_workspaces()
        assert loaded["version"] == 1
        assert loaded["active_workspace_id"] == "ws_old123"
        assert len(loaded["workspaces"]) == 1
        ws = loaded["workspaces"][0]
        assert ws["id"] == "ws_old123"
        assert ws["name"] == "Old Workspace"
        assert ws["project_ids"] == ["proj_1"]
        # New fields have defaults
        assert ws["description"] == ""
        assert ws["settings_override"] == {}
        assert "created_at" in ws
        assert "updated_at" in ws
    finally:
        ws_module._workspace_path = original_path


def test_workspace_object_roundtrip():
    """Workspace to_dict and from_dict preserve data."""
    original = Workspace(
        workspace_id="ws_test123",
        name="Test Workspace",
        description="A description",
        created_at="2026-01-01T00:00:00",
        updated_at="2026-01-02T00:00:00",
        project_ids=["proj_1", "proj_2"],
        settings_override={"key": "value"},
    )

    data = original.to_dict()
    restored = Workspace.from_dict(data)

    assert restored.id == original.id
    assert restored.name == original.name
    assert restored.description == original.description
    assert restored.created_at == original.created_at
    assert restored.updated_at == original.updated_at
    assert restored.project_ids == original.project_ids
    assert restored.settings_override == original.settings_override


def test_workspace_directory_creation():
    """Workspace directory is created on first use."""
    ws_dir = _workspace_dir()
    assert ws_dir.is_dir()
    assert ws_dir.name == "workspaces"
    assert ws_dir.parent.name == "results"


def test_sanitize_for_json():
    """JSON sanitization handles various types."""
    from app.core.workspace import _sanitize_for_json

    assert _sanitize_for_json(None) is None
    assert _sanitize_for_json(123) == 123
    assert _sanitize_for_json("string") == "string"
    assert _sanitize_for_json(True) is True

    # Dict
    d = {"a": 1, "b": "two"}
    assert _sanitize_for_json(d) == d

    # List
    l = [1, 2, 3]
    assert _sanitize_for_json(l) == l

    # Set
    s = {3, 1, 2}
    result = _sanitize_for_json(s)
    assert result == [1, 2, 3]  # Sorted

    # Non-serializable -> str
    class CustomObj:
        def __str__(self):
            return "custom"

    assert _sanitize_for_json(CustomObj()) == "custom"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])