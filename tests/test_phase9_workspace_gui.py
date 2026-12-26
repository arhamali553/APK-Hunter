"""Phase 9 Milestone 2 tests: Workspace GUI Integration.

Tests workspace selector initialization, switching, All Workspaces behavior,
active workspace persistence, create/rename/delete actions, dashboard filtering,
history filtering, empty workspace state, unassigned project visibility,
invalid/deleted active workspace recovery, and scan history preservation.
"""

from __future__ import annotations

import gc
import json
import os
import pathlib
import sys
import tempfile
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.core.workspace import (
    create_workspace,
    delete_workspace,
    get_active_workspace,
    list_workspaces,
    set_active_workspace,
    assign_project_to_workspace,
    filter_history_by_workspace,
    load_workspaces,
)
from app.gui.main_window import MainWindow
from app.gui.workspace_view import WorkspaceView
from app.core.scan_history import load_scan_history, record_completed_scan
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog


def _app():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _isolate_workspace(tmp_path, monkeypatch):
    """Redirect workspace and history storage to temp directories."""
    ws_dir = tmp_path / "workspaces"
    ws_dir.mkdir(parents=True)
    hist_dir = tmp_path / "history"
    hist_dir.mkdir(parents=True)
    fp_dir = tmp_path / "false_positives"
    fp_dir.mkdir(parents=True)

    import app.core.workspace as ws_module
    import app.core.scan_history as hist_module
    import app.core.false_positive_store as fp_module

    monkeypatch.setattr(ws_module, "_workspace_dir", lambda: ws_dir)
    monkeypatch.setattr(hist_module, "_history_dir", lambda: hist_dir)
    monkeypatch.setattr(fp_module, "_store_dir", lambda: fp_dir)

    yield
    # Properly clean up Qt widgets
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance()
    if app:
        app.processEvents()
    gc.collect()


def _create_test_scan_records(tmp_path):
    """Create test scan history records for dashboard/history filtering tests."""
    # Note: monkeypatch for history_dir is already done in the fixture

    # Record 1: APK scan for banking app
    record_completed_scan(
        result={
            "findings": [
                {"id": "SRC-ABC1", "severity": "Critical", "title": "Hardcoded secret"},
                {"id": "SRC-ABC2", "severity": "High", "title": "SQL injection"},
            ],
            "summary": {"total_findings": 2, "severity_counts": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Informational": 0}, "scan_duration": 5.0},
            "metadata": {"package_name": "com.bank.app", "file_name": "bank.apk"},
            "sha256": "abc123",
        },
        file_path="bank.apk",
        scan_mode="Standard Scan",
        sha256="abc123",
        status="Completed",
        manifest_xml="<manifest/>",
    )

    # Record 2: Project scan for e-commerce
    record_completed_scan(
        result={
            "findings": [
                {"id": "BENV-001", "severity": "Medium", "title": "Debug enabled"},
                {"id": "BENV-002", "severity": "Low", "title": "Info leak"},
            ],
            "summary": {"total_findings": 2, "severity_counts": {"Critical": 0, "High": 0, "Medium": 1, "Low": 1, "Informational": 0}, "scan_duration": 3.0},
            "metadata": {"file_name": "shop.zip"},
            "project_path": "shop.zip",
            "input_type": "project_archive",
        },
        file_path="shop.zip",
        scan_mode="Deep Scan",
        status="Completed",
    )

    # Record 3: Unassigned APK scan
    record_completed_scan(
        result={
            "findings": [
                {"id": "SRC-XYZ1", "severity": "High", "title": "Weak crypto"},
            ],
            "summary": {"total_findings": 1, "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Informational": 0}, "scan_duration": 2.0},
            "metadata": {"package_name": "com.other.app", "file_name": "other.apk"},
            "sha256": "xyz789",
        },
        file_path="other.apk",
        scan_mode="Quick Scan",
        sha256="xyz789",
        status="Completed",
        manifest_xml="<manifest/>",
    )


def test_workspace_view_initialization(tmp_path):
    """WorkspaceView initializes and shows All Workspaces option."""
    app = _app()
    view = WorkspaceView()
    view.show()

    # Should have "All Workspaces" item
    assert view._list.count() >= 1
    all_item = view._list.item(0)
    assert all_item.text() == "All Workspaces"
    assert all_item.data(Qt.ItemDataRole.UserRole) == ""

    # No workspaces yet - empty state should show
    assert view._empty.isVisible()

    view.close()
    app.processEvents()
    app.processEvents()


def test_workspace_selector_creates_workspace(tmp_path, monkeypatch):
    """WorkspaceView can create a new workspace."""
    app = _app()
    view = WorkspaceView()
    view.show()

    # Simulate creating a workspace via the dialog logic
    from app.core.workspace import create_workspace
    ws = create_workspace("Test Workspace", "A test description")
    assert ws is not None

    # Refresh view
    view.refresh()

    # Should now show the workspace
    assert view._list.count() == 2  # All Workspaces + 1 workspace
    ws_item = view._list.item(1)
    assert ws_item.text() == "Test Workspace"
    assert ws_item.data(Qt.ItemDataRole.UserRole) == ws.id

    view.close()
    app.processEvents()


def test_workspace_switching_filters_dashboard(tmp_path):
    """Switching workspace filters dashboard and history."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create a workspace and assign one project to it
    ws = create_workspace("Banking Workspace")
    assign_project_to_workspace(ws.id, "apk:com.bank.app")

    # Set as active
    set_active_workspace(ws.id)

    # Create main window
    window = MainWindow()
    window.show()

    # Give time for UI to initialize
    QApplication.processEvents()

    # Refresh history and dashboard
    window._refresh_history_and_dashboard()

    # Dashboard should show only banking app (1 scan, 2 findings)
    history = window._dashboard_view._last_labels["file_name"].text()
    assert "bank" in history.lower() or "bank.apk" in history

    # History view should show 1 record
    hist_table = window._history_view._table
    assert hist_table.rowCount() == 1

    # Switch to All Workspaces
    window._on_workspace_changed("")

    # Dashboard should now show all 3 scans
    history = load_scan_history()
    active_ws = get_active_workspace()
    assert active_ws is None

    window._refresh_history_and_dashboard()
    hist_table = window._history_view._table
    assert hist_table.rowCount() == 3  # All three scans

    window.close()


def test_active_workspace_persistence(tmp_path, monkeypatch):
    """Active workspace selection persists across app restarts."""
    app = _app()

    # Create workspace and set as active
    ws = create_workspace("Persistent Workspace")
    set_active_workspace(ws.id)

    # Create window - should load active workspace
    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # Check sidebar combo has correct active workspace
    combo = window._sidebar._workspace_combo
    assert combo.currentData() == ws.id

    window.close()

    # Create new window instance - should still have active workspace
    window2 = MainWindow()
    window2.show()
    QApplication.processEvents()

    combo2 = window2._sidebar._workspace_combo
    assert combo2.currentData() == ws.id

    window2.close()


def test_create_rename_delete_workspace_via_gui(tmp_path, monkeypatch):
    """Test create, rename, delete workspace through GUI actions."""
    app = _app()
    view = WorkspaceView()
    view.show()

    # Create workspace via create_workspace (simulating dialog)
    ws = create_workspace("Original Name")
    view.refresh()

    assert view._list.count() == 2  # All Workspaces + 1

    # Rename workspace
    from app.core.workspace import rename_workspace
    rename_workspace(ws.id, "Renamed Name")
    view.refresh()

    ws_item = view._list.item(1)
    assert ws_item.text() == "Renamed Name"

    # Delete workspace
    from app.core.workspace import delete_workspace
    delete_workspace(ws.id)
    view.refresh()

    # Should only have All Workspaces now
    assert view._list.count() == 1
    assert view._list.item(0).text() == "All Workspaces"

    view.close()
    app.processEvents()


def test_dashboard_filtering_by_workspace(tmp_path):
    """Dashboard correctly filters by active workspace.

    Note: Dashboard shows stats for the LATEST scan in the filtered history,
    not aggregated across all scans (by design to avoid double-counting).
    """
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create workspace for banking
    ws = create_workspace("Banking")
    assign_project_to_workspace(ws.id, "apk:com.bank.app")

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # Test with workspace active - latest scan in workspace is bank.apk
    set_active_workspace(ws.id)
    window._refresh_history_and_dashboard()

    # Dashboard should show banking stats (latest scan: bank.apk has 2 findings, 1 Critical, 1 High)
    sev_cards = window._dashboard_view.severity_cards
    assert sev_cards["Critical"].value_text() == "1"
    assert sev_cards["High"].value_text() == "1"

    # Switch to All Workspaces - latest scan overall is other.apk
    set_active_workspace(None)
    window._refresh_history_and_dashboard()

    # Dashboard should show stats for latest scan (other.apk: 1 High finding)
    assert sev_cards["Critical"].value_text() == "0"
    assert sev_cards["High"].value_text() == "1"  # from other.apk
    assert sev_cards["Medium"].value_text() == "0"
    assert sev_cards["Low"].value_text() == "0"

    window.close()


def test_history_filtering_by_workspace(tmp_path, monkeypatch):
    """History view correctly filters by active workspace."""
    app = _app()
    _create_test_scan_records(tmp_path)

    ws = create_workspace("Test Workspace")
    assign_project_to_workspace(ws.id, "apk:com.bank.app")

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # With workspace active
    set_active_workspace(ws.id)
    window._refresh_history_and_dashboard()

    hist_table = window._history_view._table
    assert hist_table.rowCount() == 1  # Only banking scan

    # Verify it's the banking scan
    file_item = hist_table.item(0, 1)
    assert "bank" in file_item.text().lower()

    # Switch to All Workspaces
    set_active_workspace(None)
    window._refresh_history_and_dashboard()

    hist_table = window._history_view._table
    assert hist_table.rowCount() == 3  # All scans

    window.close()


def test_empty_workspace_state(tmp_path):
    """Empty workspace shows no scans in dashboard/history."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create workspace but don't assign any projects
    ws = create_workspace("Empty Workspace")

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    set_active_workspace(ws.id)
    window._refresh_history_and_dashboard()

    # Navigate to dashboard page to make it visible
    window._on_page_selected(0)
    QApplication.processEvents()

    # Dashboard should show empty state
    assert window._dashboard_view._empty_panel.isVisible()
    assert not window._dashboard_view._last_scan_panel.isVisible()

    # History should show 0 scans (Analysis History is at index 6)
    window._on_page_selected(6)
    QApplication.processEvents()
    hist_table = window._history_view._table
    assert hist_table.rowCount() == 0
    assert window._history_view._empty.isVisible()

    window.close()


def test_unassigned_projects_visible_in_all_workspaces(tmp_path, monkeypatch):
    """Projects not assigned to any workspace are visible in All Workspaces."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create workspace with only banking app
    ws = create_workspace("Banking")
    assign_project_to_workspace(ws.id, "apk:com.bank.app")

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # With workspace active - only banking
    set_active_workspace(ws.id)
    window._refresh_history_and_dashboard()
    assert window._history_view._table.rowCount() == 1

    # With All Workspaces - should see all 3 including unassigned "other.apk"
    set_active_workspace(None)
    window._refresh_history_and_dashboard()
    assert window._history_view._table.rowCount() == 3

    # Verify other.apk (unassigned) is visible
    hist_table = window._history_view._table
    files = [hist_table.item(r, 1).text().lower() for r in range(hist_table.rowCount())]
    assert "other.apk" in files
    assert "bank.apk" in files
    assert "shop.zip" in files

    window.close()


def test_invalid_active_workspace_recovery(tmp_path, monkeypatch):
    """App handles deleted/invalid active workspace gracefully."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create workspace and set as active
    ws = create_workspace("Temp Workspace")
    set_active_workspace(ws.id)

    # Delete the workspace directly (simulating external deletion)
    delete_workspace(ws.id)

    # Create window - should fall back to All Workspaces
    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # Active workspace should be None (All Workspaces)
    active = get_active_workspace()
    assert active is None

    # Dashboard should show all scans
    assert window._history_view._table.rowCount() == 3

    window.close()


def test_deleted_workspace_does_not_affect_scan_history(tmp_path, monkeypatch):
    """Deleting a workspace does not modify scan history records."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Verify initial history count
    initial_history = load_scan_history()
    assert len(initial_history) == 3

    # Create and delete workspace
    ws = create_workspace("To Delete")
    assign_project_to_workspace(ws.id, "apk:com.bank.app")
    delete_workspace(ws.id)

    # History should be unchanged
    history = load_scan_history()
    assert len(history) == 3

    # Verify scan data integrity
    for rec in history:
        assert rec.get("scan_id") is not None
        assert rec.get("file_name") is not None
        assert rec.get("result_snapshot") is not None


def test_history_comparison_preserved(tmp_path, monkeypatch):
    """Scan comparison still works correctly with workspace filtering."""
    app = _app()
    _create_test_scan_records(tmp_path)

    # Create two scans for the same project (simulate rescans)
    # We already have 3 scans - use banking for comparison
    history = load_scan_history()
    banking_scans = [r for r in history if "bank" in r.get("file_name", "").lower()]
    assert len(banking_scans) >= 1

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    window._refresh_history_and_dashboard()

    # Select banking scans in comparison combo
    combo_base = window._history_view._combo_base
    combo_target = window._history_view._combo_target

    # Should have at least 1 item
    assert combo_base.count() >= 1
    assert combo_target.count() >= 1

    # Comparison should work
    diff = window._history_view.run_comparison()
    assert "comparable" in diff

    window.close()


def test_workspace_selector_keyboard_accessible(tmp_path):
    """Workspace combo in sidebar is keyboard accessible."""
    app = _app()
    window = MainWindow()
    window.show()
    QApplication.processEvents()

    combo = window._sidebar._workspace_combo
    assert combo.isEnabled()
    # Focus policy is a method, not an attribute
    assert combo.focusPolicy() != Qt.FocusPolicy.NoFocus

    # Should be able to focus and navigate
    combo.setFocus()
    assert combo.hasFocus()

    window.close()


def test_workspace_list_sorted_alphabetically(tmp_path, monkeypatch):
    """Workspace list in sidebar is sorted alphabetically."""
    app = _app()

    create_workspace("Zebra Workspace")
    create_workspace("Alpha Workspace")
    create_workspace("Beta Workspace")

    window = MainWindow()
    window.show()
    QApplication.processEvents()

    combo = window._sidebar._workspace_combo

    # Index 0 is "All Workspaces", then alphabetical
    assert combo.itemText(1) == "Alpha Workspace"
    assert combo.itemText(2) == "Beta Workspace"
    assert combo.itemText(3) == "Zebra Workspace"

    window.close()


def test_workspace_settings_override_persisted(tmp_path, monkeypatch):
    """Workspace settings overrides are saved and loaded."""
    from app.core.workspace import set_workspace_settings_override, get_workspace_settings_override

    ws = create_workspace("Settings Test")
    overrides = {"history_retention": 100, "custom_key": "custom_value"}

    set_workspace_settings_override(ws.id, overrides)
    retrieved = get_workspace_settings_override(ws.id)

    assert retrieved == overrides


def test_workspace_view_signals_emitted(tmp_path, monkeypatch):
    """WorkspaceView emits signals on workspace changes."""
    app = _app()
    view = WorkspaceView()
    view.show()

    signals_received = {"changed": None, "created": None, "deleted": None}

    def on_changed(ws_id):
        signals_received["changed"] = ws_id

    def on_created(ws_id):
        signals_received["created"] = ws_id

    def on_deleted(ws_id):
        signals_received["deleted"] = ws_id

    view.workspace_changed.connect(on_changed)
    view.workspace_created.connect(on_created)
    view.workspace_deleted.connect(on_deleted)

    # Mock QMessageBox to avoid blocking in headless tests
    from PySide6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)

    # Create workspace via core API
    ws = create_workspace("Signal Test")
    view.refresh()

    # Simulate clicking the item to select it (this emits workspace_changed)
    view._on_item_clicked(view._workspace_items[ws.id])
    app.processEvents()

    # workspace_changed should be emitted when clicking
    assert signals_received["changed"] == ws.id
    # workspace_created is only emitted when creating via the dialog

    # Delete workspace (mocked QMessageBox)
    view._delete_workspace(ws.id)
    app.processEvents()

    assert signals_received["deleted"] == ws.id

    view.close()
    app.processEvents()
    app.processEvents()


def test_sidebar_collapse_preserves_workspace_combo(tmp_path, monkeypatch):
    """Collapsing sidebar preserves workspace selector functionality."""
    app = _app()
    window = MainWindow()
    window.show()
    QApplication.processEvents()

    # Add workspaces
    create_workspace("Collapse Test")
    window._refresh_workspace_selector()

    combo_before = window._sidebar._workspace_combo
    active_before = combo_before.currentData()

    # Collapse sidebar
    window._sidebar.set_collapsed(True)
    QApplication.processEvents()

    # Expand sidebar
    window._sidebar.set_collapsed(False)
    QApplication.processEvents()

    combo_after = window._sidebar._workspace_combo
    active_after = combo_after.currentData()

    # Active workspace should be preserved
    assert active_before == active_after

    window.close()


def test_sidebar_combo_create_workspace(tmp_path, monkeypatch):
    """User can create workspace via sidebar combo box 'Create Workspace...' option.

    Reproduces user workflow: open app → click sidebar combo →
    select 'Create Workspace...' → workspace appears in selector.
    """
    app = _app()
    window = MainWindow()
    window.show()
    QApplication.processEvents()

    combo = window._sidebar._workspace_combo

    # Initially only "All Workspaces" and "Create Workspace..."
    assert combo.count() == 2
    assert combo.itemText(0) == "All Workspaces"
    assert combo.itemText(1) == "Create Workspace..."
    assert combo.itemData(0) == ""
    assert combo.itemData(1) == "__CREATE__"

    # Track if dialog was opened
    dialog_opened = {"opened": False, "accepted": False}

    def mock_dialog_exec(self):
        dialog_opened["opened"] = True
        return QDialog.DialogCode.Accepted

    def mock_get_values(self):
        dialog_opened["accepted"] = True
        return "Test Workspace From Combo", "Created via sidebar combo"

    # Patch the WorkspaceDialog to capture if it opens
    from app.gui.workspace_view import WorkspaceDialog
    monkeypatch.setattr(WorkspaceDialog, "exec", mock_dialog_exec)
    monkeypatch.setattr(WorkspaceDialog, "get_values", mock_get_values)

    # Simulate user clicking combo and selecting "Create Workspace..."
    combo.setCurrentIndex(1)  # "Create Workspace..."
    QApplication.processEvents()

    # Give time for QTimer.singleShot to fire
    for _ in range(10):
        QApplication.processEvents()
        if dialog_opened["opened"]:
            break

    # Verify dialog was opened
    assert dialog_opened["opened"], "WorkspaceDialog should have been opened"

    # Verify dialog was accepted (user clicked OK)
    assert dialog_opened["accepted"], "Dialog should have been accepted"

    # Verify workspace was created and appears in combo
    # Refresh to pick up new workspace
    window._refresh_workspace_selector()
    QApplication.processEvents()

    # Combo should now have: All Workspaces, new workspace, Create Workspace...
    assert combo.count() == 3
    assert combo.itemText(0) == "All Workspaces"
    assert combo.itemText(1) == "Test Workspace From Combo"
    assert combo.itemText(2) == "Create Workspace..."

    # Select the new workspace
    combo.setCurrentIndex(1)
    QApplication.processEvents()

    # Active workspace should be updated
    active_ws = get_active_workspace()
    assert active_ws is not None
    assert active_ws.id == combo.itemData(1)

    window.close()
    app.processEvents()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])