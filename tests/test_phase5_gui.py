"""PySide6 Phase 5 GUI and Core tests (Dashboard, History, Comparison, Command Palette, Settings)."""

from __future__ import annotations

import gc
import os
import pathlib
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

from app.core.false_positive_store import _invalidate_cache, mark_finding_false_positive
from app.core.scan_history import (
    MAX_MANIFEST_XML_BYTES,
    clear_scan_history,
    compare_scans,
    delete_scan_record,
    load_scan_history,
    record_completed_scan,
)
from app.gui.command_palette import CommandPaletteDialog, PaletteCommand
from app.gui.main_window import MainWindow


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _isolate_stores(tmp_path, monkeypatch):
    hist_dir = tmp_path / "history"
    fp_dir = tmp_path / "fp"
    hist_dir.mkdir(parents=True, exist_ok=True)
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: hist_dir)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    _invalidate_cache()
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()


def _temp_settings(tmp_path: pathlib.Path) -> QSettings:
    return QSettings(str(tmp_path / "phase5_test.ini"), QSettings.Format.IniFormat)


def _sample_result(
    file_name: str = "demo.zip",
    findings: list[dict] | None = None,
    input_type: str = "project_archive",
) -> dict:
    if findings is None:
        findings = [
            {
                "id": "BAK-100000000001",
                "rule_id": "BSQL001",
                "severity": "Critical",
                "title": "SQL Injection",
                "affected_file": "api/users.py",
                "evidence": "cursor.execute(f'SELECT * ...')",
                "confidence": "High",
                "status": "Confirmed",
                "analyzer": "Backend Analyzer",
            },
            {
                "id": "SRC-200000000002",
                "rule_id": "SRC005",
                "severity": "Medium",
                "title": "Weak Hash MD5",
                "affected_file": "app/hash.py",
                "evidence": "hashlib.md5()",
                "confidence": "High",
                "status": "Potential",
                "analyzer": "Source Analyzer",
            },
        ]
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        s = f.get("severity", "Informational")
        if s in sev_counts:
            sev_counts[s] += 1
    return {
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "severity_counts": sev_counts,
            "scan_duration": 0.42,
        },
        "metadata": {
            "package_name": "com.example.app" if input_type == "apk" else file_name,
            "file_name": file_name,
            "input_type": input_type,
        },
        "project_path": file_name if input_type == "project_archive" else "",
        "input_type": input_type,
        "cache_hit": False,
    }


# ---------------------------------------------------------------------------
# 1. Dashboard Statistics & Empty State
# ---------------------------------------------------------------------------

def test_dashboard_empty_state_real_stats_and_clickable_severity(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    # Empty state when no scans exist
    win._sidebar.set_current(0)
    win._on_page_selected(0)
    assert win._pages.currentWidget() is win._dashboard_view
    assert win._dashboard_view.tile_total_scans.value_label.text() == "0"
    assert win._dashboard_view.tile_total_findings.value_label.text() == "0"
    assert win._dashboard_view._empty_panel.isVisible()
    assert not win._dashboard_view._last_scan_panel.isVisible()

    # Mark one finding as False Positive and record a completed scan
    mark_finding_false_positive("SRC-200000000002", True)
    res = _sample_result("app_v1.zip")
    win._on_scan_completed(res)

    win._sidebar.set_current(0)
    win._on_page_selected(0)
    assert not win._dashboard_view._empty_panel.isVisible()
    assert win._dashboard_view._last_scan_panel.isVisible()
    assert win._dashboard_view.tile_total_scans.value_label.text() == "1"
    assert win._dashboard_view.tile_total_findings.value_label.text() == "2"
    assert win._dashboard_view.tile_false_positives.value_label.text() == "1"
    assert win._dashboard_view.severity_cards["Critical"].value_text() == "1"
    assert win._dashboard_view.severity_cards["Medium"].value_text() == "1"
    assert win._dashboard_view._last_labels["file_name"].text() == "app_v1.zip"

    # Clicking Critical severity card navigates to Findings filtered to Critical
    win._dashboard_view.severity_cards["Critical"].clicked.emit("Critical")
    assert win._pages.currentWidget() is win._findings_hub_page
    assert win._hub_findings_search.text() == "Critical"
    assert win._hub_findings_table.rowCount() == 1
    win.close()


# ---------------------------------------------------------------------------
# 2. Scan History Persistence, Corrupted Handling, Deletion & Restoration
# ---------------------------------------------------------------------------

def test_scan_history_persistence_corrupted_deletion_and_restoration(tmp_path, monkeypatch):
    _app()
    hist_dir = tmp_path / "history"
    corrupt_file = hist_dir / "scan_history.json"
    corrupt_file.write_text("{broken json!!!", encoding="utf-8")
    assert load_scan_history() == []

    s = _temp_settings(tmp_path)
    s.setValue("confirm_history_delete", False)

    win1 = MainWindow(settings=s)
    res = _sample_result("backend_proj.zip")
    win1._on_scan_completed(res)
    win1.close()

    # Reopen window -> history persists on disk and restores into ScanHistoryView
    win2 = MainWindow(settings=s)
    history = load_scan_history()
    assert len(history) == 1
    scan_id = history[0]["scan_id"]
    assert win2._history_view._table.rowCount() == 1

    # Restore scan result from history -> preserves deterministic IDs & evidence
    win2._restore_scan_from_history(scan_id)
    assert win2._findings_table.rowCount() == 2
    assert win2._findings_model.finding_at(0)["id"] == "BAK-100000000001"
    assert win2._findings_model.finding_at(0)["evidence"] == "cursor.execute(f'SELECT * ...')"
    # Restoring from history must NOT create a duplicate history record
    assert len(load_scan_history()) == 1

    # Delete individual record
    assert delete_scan_record(scan_id) is True
    assert load_scan_history() == []

    # Record 2 scans and clear history
    record_completed_scan(_sample_result("a.zip"))
    record_completed_scan(_sample_result("b.zip"))
    assert len(load_scan_history()) == 2
    assert clear_scan_history() is True
    assert load_scan_history() == []
    win2.close()


# ---------------------------------------------------------------------------
# 3. Scan Comparison
# ---------------------------------------------------------------------------

def test_scan_comparison_new_resolved_unchanged_severity_fp_and_unrelated(tmp_path):
    _app()
    base_findings = [
        {
            "id": "ID-UNCHANGED",
            "severity": "Low",
            "title": "Info Log",
            "affected_file": "a.py",
            "status": "Potential",
        },
        {
            "id": "ID-RESOLVED",
            "severity": "High",
            "title": "Old Bug",
            "affected_file": "b.py",
            "status": "Confirmed",
        },
        {
            "id": "ID-SEV-CHANGE",
            "severity": "Medium",
            "title": "Auth Issue",
            "affected_file": "c.py",
            "status": "Potential",
        },
    ]
    target_findings = [
        {
            "id": "ID-UNCHANGED",
            "severity": "Low",
            "title": "Info Log",
            "affected_file": "a.py",
            "status": "False Positive",
            "false_positive": True,
        },
        {
            "id": "ID-SEV-CHANGE",
            "severity": "Critical",
            "title": "Auth Issue",
            "affected_file": "c.py",
            "status": "Potential",
        },
        {
            "id": "ID-NEW",
            "severity": "High",
            "title": "New Secret",
            "affected_file": "d.py",
            "status": "Confirmed",
        },
    ]

    rec_base = record_completed_scan(_sample_result("proj.zip", base_findings))
    rec_target = record_completed_scan(_sample_result("proj.zip", target_findings))
    diff = compare_scans(rec_base, rec_target)
    assert diff["comparable"] is True
    assert [f["id"] for f in diff["new_findings"]] == ["ID-NEW"]
    assert [f["id"] for f in diff["resolved_findings"]] == ["ID-RESOLVED"]
    assert [f["id"] for f in diff["unchanged_findings"]] == ["ID-UNCHANGED"]
    assert len(diff["severity_changes"]) == 1
    assert diff["severity_changes"][0]["from_severity"] == "Medium"
    assert diff["severity_changes"][0]["to_severity"] == "Critical"
    assert len(diff["false_positive_changes"]) == 1
    assert diff["false_positive_changes"][0]["id"] == "ID-UNCHANGED"

    # Unrelated projects must NOT be compared as the same application
    rec_other = record_completed_scan(_sample_result("other_app.zip", base_findings))
    bad_diff = compare_scans(rec_base, rec_other)
    assert bad_diff["comparable"] is False
    assert "unrelated" in bad_diff["reason"].lower()

    # Verify UI comparison panel renders both valid diff and unrelated notice
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()
    win._sidebar.set_current(6)
    win._on_page_selected(6)
    win._history_view._combo_base.setCurrentIndex(2)    # rec_base (oldest)
    win._history_view._combo_target.setCurrentIndex(1)  # rec_target
    ui_diff = win._history_view.run_comparison()
    assert ui_diff["comparable"] is True
    assert win._history_view._cmp_tree.isVisible()
    assert "New: 1" in win._history_view._cmp_summary.text()

    win._history_view._combo_target.setCurrentIndex(0)  # rec_other
    ui_bad = win._history_view.run_comparison()
    assert ui_bad["comparable"] is False
    assert win._history_view._cmp_notice.isVisible()
    win.close()


# ---------------------------------------------------------------------------
# 4. Command Palette (Ctrl+K) & Keyboard Navigation
# ---------------------------------------------------------------------------

def test_command_palette_search_keyboard_execution_and_disabled_states(tmp_path):
    _app()
    executed: list[str] = []
    cmds = [
        PaletteCommand("a", "Open Dashboard", "Navigate", lambda: executed.append("dash"), enabled=True),
        PaletteCommand("b", "Start Quick Scan", "Scan", lambda: executed.append("quick"), enabled=False, disabled_reason="Load file"),
        PaletteCommand("c", "Open Settings", "Navigate", lambda: executed.append("settings"), enabled=True),
    ]
    dlg = CommandPaletteDialog(cmds)
    assert dlg.command_count() == 3

    # Filter narrows list
    dlg._search.setText("Settings")
    assert dlg.command_count() == 1

    # Clear filter, test keyboard Down + Enter execution
    dlg._search.setText("")
    assert dlg.command_count() == 3
    dlg._list.setCurrentRow(0)
    down_evt = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Down, Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(dlg._search, down_evt)
    assert dlg._list.currentRow() == 1

    # Row 1 is disabled -> Enter must NOT execute it
    enter_evt = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(dlg._search, enter_evt)
    assert executed == []

    # Move to row 2 (enabled) -> Enter executes and closes
    QApplication.sendEvent(dlg._search, down_evt)
    assert dlg._list.currentRow() == 2
    QApplication.sendEvent(dlg._search, enter_evt)
    assert executed == ["settings"]

    # Escape closes palette cleanly
    dlg2 = CommandPaletteDialog(cmds)
    esc_evt = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(dlg2._search, esc_evt)
    assert dlg2.result() == CommandPaletteDialog.DialogCode.Rejected

    # MainWindow builds complete palette with proper disabled states when empty
    win = MainWindow(settings=_temp_settings(tmp_path))
    win_cmds = {c.command_id: c for c in win._build_palette_commands()}
    for required in (
        "open_apk", "open_zip", "scan_quick", "scan_standard", "scan_deep",
        "nav_dashboard", "nav_findings", "nav_history", "export_csv", "export_pdf",
        "nav_settings", "reset_workspace",
    ):
        assert required in win_cmds
    assert win_cmds["open_apk"].enabled is True
    assert win_cmds["scan_quick"].enabled is False
    assert win_cmds["export_csv"].enabled is False
    win.close()


# ---------------------------------------------------------------------------
# 5. Workspace Navigation & Settings Persistence
# ---------------------------------------------------------------------------

def test_workspace_navigation_and_settings_persistence(tmp_path):
    _app()
    s = _temp_settings(tmp_path)
    export_dir = tmp_path / "exports"
    export_dir.mkdir()

    win1 = MainWindow(settings=s)
    win1.show()

    # Navigation checks
    win1._sidebar.set_current(0)
    win1._on_page_selected(0)
    assert win1._pages.currentWidget() is win1._dashboard_view

    win1._sidebar.set_current(6)
    win1._on_page_selected(6)
    assert win1._pages.currentWidget() is win1._history_view

    win1._sidebar.set_current(1)
    win1._on_page_selected(1)
    assert win1._pages.currentWidget() is win1._scroll
    assert win1._inspector_tabs.currentIndex() == 0

    win1._inspector_tabs.setCurrentIndex(1)
    assert win1._inspector_tabs.currentIndex() == 1

    win1._sidebar.set_current(15)
    win1._on_page_selected(15)
    assert win1._pages.currentWidget() is win1._settings_view

    # Configure and save settings
    win1._settings_view._export_dir_edit.setText(str(export_dir))
    win1._settings_view._chk_remember_dir.setChecked(False)
    win1._settings_view._chk_scan_log_visible.setChecked(True)
    win1._settings_view._chk_confirm_delete.setChecked(False)
    win1._settings_view._spin_retention.setValue(25)
    win1._settings_view._btn_save.click()

    assert win1._default_export_path("out.csv") == os.path.join(str(export_dir), "out.csv")
    assert win1._scan_log.is_expanded() is True
    win1.close()

    # Reopen and verify settings persisted
    win2 = MainWindow(settings=s)
    assert win2._default_export_dir == str(export_dir)
    assert win2._remember_last_dir is False
    assert win2._scan_log.is_expanded() is True
    assert win2._confirm_history_delete is False
    assert win2._history_retention == 25
    win2.close()


# ---------------------------------------------------------------------------
# 6. Phase 5 Audit Fixes: Repeated Scans, Missing/Duplicate IDs, Cancel Guard
# ---------------------------------------------------------------------------

def test_dashboard_no_double_counting_on_repeated_scans(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    mark_finding_false_positive("SRC-200000000002", True)
    for _ in range(3):
        win._on_scan_completed(_sample_result("repeat_app.zip"))

    # All 3 scan records preserved in history
    assert len(load_scan_history()) == 3

    win._sidebar.set_current(0)
    win._on_page_selected(0)
    assert win._dashboard_view.tile_total_scans.value_label.text() == "3"
    assert win._dashboard_view.tile_total_findings.value_label.text() == "2"
    assert win._dashboard_view.tile_false_positives.value_label.text() == "1"
    assert win._dashboard_view.severity_cards["Critical"].value_text() == "1"
    assert win._dashboard_view.severity_cards["Medium"].value_text() == "1"

    # Clicking Critical card displays exact 1 finding matching the card count
    win._dashboard_view.severity_cards["Critical"].clicked.emit("Critical")
    assert win._hub_findings_search.text() == "Critical"
    assert win._hub_findings_table.rowCount() == 1
    win.close()


def test_scan_comparison_missing_and_duplicate_ids(tmp_path):
    _app()
    base_findings = [
        {"id": "", "severity": "High", "title": "Missing ID Base"},
        {"id": "DUP-1", "severity": "Low", "title": "Dup A"},
        {"id": "DUP-1", "severity": "High", "title": "Dup B"},
        {"id": "VALID-1", "severity": "Medium", "title": "Valid Issue"},
    ]
    target_findings = [
        {"id": None, "severity": "High", "title": "Missing ID Target"},
        {"id": "DUP-1", "severity": "High", "title": "Dup B"},
        {"id": "VALID-1", "severity": "Medium", "title": "Valid Issue"},
        {"id": "VALID-2", "severity": "Critical", "title": "New Valid"},
    ]

    rec_base = record_completed_scan(_sample_result("dup_proj.zip", base_findings))
    rec_target = record_completed_scan(_sample_result("dup_proj.zip", target_findings))
    diff = compare_scans(rec_base, rec_target)

    assert diff["comparable"] is True
    assert diff["unreliable"] is True
    assert diff["missing_id_counts"] == {"base": 1, "target": 1}
    assert diff["duplicate_ids"] == {"base": ["DUP-1"], "target": []}
    assert len(diff["warnings"]) == 2
    assert any("missing finding ids" in w.lower() for w in diff["warnings"])
    assert any("duplicate finding id" in w.lower() for w in diff["warnings"])
    # Valid deterministic IDs are still compared accurately without inventing IDs
    assert [f["id"] for f in diff["unchanged_findings"]] == ["VALID-1"]
    assert [f["id"] for f in diff["new_findings"]] == ["VALID-2"]

    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()
    win._sidebar.set_current(6)
    win._on_page_selected(6)
    win._history_view._combo_base.setCurrentIndex(1)
    win._history_view._combo_target.setCurrentIndex(0)
    win._history_view.run_comparison()
    assert win._history_view._cmp_notice.isVisible()
    assert "duplicate" in win._history_view._cmp_notice.text().lower()
    win.close()


def test_cancelled_and_failed_scans_not_recorded_in_history(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    win._on_scan_completed({
        "canceled": True,
        "findings": [{"id": "SHOULD-NOT-SAVE", "severity": "High", "title": "Partial"}],
        "summary": {"total_findings": 1},
    })
    assert load_scan_history() == []
    assert win._scan_results is None
    assert "cancelled" in win._prog_stage.text().lower()

    win._on_scan_completed({
        "success": False,
        "error": "Engine error",
        "findings": [],
    })
    assert load_scan_history() == []
    assert win._scan_results is None
    win.close()


def test_immediate_history_retention_trim_and_increase(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    for i in range(8):
        record_completed_scan(_sample_result(f"proj_{i}.zip"))
    assert len(load_scan_history()) == 8

    # Reduce retention to 5 and save -> immediately trims oldest, keeps 5 newest
    win._settings_view._spin_retention.setValue(5)
    win._settings_view._btn_save.click()
    trimmed = load_scan_history()
    assert len(trimmed) == 5
    assert [r["file_name"] for r in trimmed] == [
        "proj_7.zip", "proj_6.zip", "proj_5.zip", "proj_4.zip", "proj_3.zip"
    ]
    assert win._history_view._table.rowCount() == 5

    # Increase retention to 25 -> must NOT delete any existing records
    win._settings_view._spin_retention.setValue(25)
    win._settings_view._btn_save.click()
    after_inc = load_scan_history()
    assert len(after_inc) == 5
    assert [r["file_name"] for r in after_inc] == [
        "proj_7.zip", "proj_6.zip", "proj_5.zip", "proj_4.zip", "proj_3.zip"
    ]
    win.close()


def test_manifest_xml_snapshot_restoration_and_size_limit(tmp_path):
    _app()
    small_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.xml">'
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<application android:label="DemoXML">'
        '<activity android:name=".MainActivity" android:exported="true"/>'
        '</application></manifest>'
    )
    apk_res = _sample_result("demo.apk", input_type="apk")
    apk_res["metadata"]["apk_object"] = object()  # non-serializable sentinel

    rec_ok = record_completed_scan(apk_res, file_path="demo.apk", manifest_xml=small_xml)
    assert rec_ok is not None
    assert "apk_object" not in rec_ok["result_snapshot"]["metadata"]
    assert rec_ok["result_snapshot"]["metadata"]["manifest_xml"] == small_xml
    assert rec_ok["result_snapshot"]["metadata"]["manifest_xml_omitted"] is False

    # Restore in MainWindow -> ManifestViewerPanel receives raw_xml & structured data
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()
    win._restore_scan_from_history(rec_ok["scan_id"])
    assert win._manifest_panel._btn_toggle_xml.isEnabled() is True
    assert win._manifest_panel._xml_edit.toPlainText() == small_xml
    assert "1 component(s)" in win._manifest_panel._status_lbl.text()

    # Oversized manifest XML (> MAX_MANIFEST_XML_BYTES) is omitted to bound history size
    huge_xml = "<manifest>" + ("A" * (MAX_MANIFEST_XML_BYTES + 2048)) + "</manifest>"
    rec_big = record_completed_scan(apk_res, file_path="huge.apk", manifest_xml=huge_xml)
    assert rec_big is not None
    assert "manifest_xml" not in rec_big["result_snapshot"]["metadata"]
    assert rec_big["result_snapshot"]["metadata"]["manifest_xml_omitted"] is True

    win._restore_scan_from_history(rec_big["scan_id"])
    assert win._manifest_panel._btn_toggle_xml.isEnabled() is False
    win.close()


