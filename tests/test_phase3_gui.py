"""PySide6 Phase 3 GUI tests (Scan Logs, Manifest Viewer, Permissions, False Positives, Syntax Highlighting)."""

from __future__ import annotations

import csv
import gc
import os
import pathlib
import sys
import zipfile
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QApplication

from app.gui.findings_view import is_finding_false_positive
from app.gui.main_window import MainWindow
from app.gui.syntax import (
    CodeSyntaxHighlighter,
    detect_language_from_filename,
    language_display_name,
)
from app.gui.workspace_panels import (
    CollapsibleScanLogPanel,
    ManifestViewerPanel,
    PermissionAnalysisPanel,
    classify_android_permission,
    extract_manifest_summary,
    sanitize_log_message,
)


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _flush_qt_events():
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()


def _temp_settings(tmp_path: pathlib.Path) -> QSettings:
    return QSettings(str(tmp_path / "phase3_test.ini"), QSettings.Format.IniFormat)


def _load_sample_findings(win: MainWindow) -> list[dict]:
    findings = [
        {
            "id": "BAK-111122223333",
            "rule_id": "BSQL001",
            "severity": "Critical",
            "title": "SQL Injection via F-String",
            "description": "Unsanitized user input interpolated into SQL.",
            "affected_file": "api/users.py",
            "line_number": 12,
            "code_snippet": 'def query(uid):\n    # unsafe query\n    return cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
            "evidence": 'Rule BSQL001 matched on line 12: cursor.execute(f"SELECT ...")',
            "confidence": "High",
            "proof_level": "Static Pattern Match",
            "impact": "SQL data exfiltration.",
            "remediation": "Use parameterized SQL queries.",
            "status": "Confirmed",
            "analyzer": "Backend Analyzer",
        },
        {
            "id": "SRC-444455556666",
            "rule_id": "SRC005",
            "severity": "Medium",
            "title": "Weak Hash Algorithm",
            "description": "Use of MD5 digest.",
            "affected_file": "mobile/CryptoHelper.java",
            "line_number": 9,
            "code_snippet": 'MessageDigest md = MessageDigest.getInstance("MD5"); // legacy',
            "evidence": "Rule SRC005 matched at line 9.",
            "confidence": "High",
            "proof_level": "Static Pattern Match",
            "impact": "Weak collision resistance.",
            "remediation": "Use SHA-256.",
            "status": "Potential",
            "analyzer": "Source Analyzer",
        },
    ]
    win._on_scan_completed({
        "findings": findings,
        "summary": {
            "total_findings": 2,
            "severity_counts": {"Critical": 1, "Medium": 1},
            "scan_duration": 0.15,
        },
        "metadata": {"package_name": "demo.zip", "file_name": "demo.zip"},
        "project_path": "demo.zip",
        "input_type": "project_archive",
        "cache_hit": False,
    })
    return findings


# ---------------------------------------------------------------------------
# 1. Collapsible Scan Logs Tests
# ---------------------------------------------------------------------------

def test_collapsible_scan_log_expand_collapse_persistence_and_redaction(tmp_path):
    _app()
    s = _temp_settings(tmp_path)
    win = MainWindow(settings=s)
    win.show()  # Required for isVisible() to return True in offscreen Qt

    log_panel = win._scan_log
    assert isinstance(log_panel, CollapsibleScanLogPanel)
    assert not log_panel.is_expanded()
    assert log_panel._btn_toggle.text() == "Expand"

    # Toggle open
    log_panel.toggle()
    assert log_panel.is_expanded()
    assert log_panel._btn_toggle.text() == "Collapse"

    # Secret sanitization & responsiveness
    log_panel.append_log("Scanning started on app.apk", "INFO")
    log_panel.append_log("Unexpected error: password=mySuperSecretValue123", "WARN")
    text = log_panel.log_text()
    assert "Scanning started on app.apk" in text
    assert "mySuperSecretValue123" not in text
    assert "[REDACTED]" in text
    assert log_panel.entry_count >= 2

    # Save & restore expanded state via QSettings
    win._save_settings()
    win.close()

    win2 = MainWindow(settings=s)
    assert win2._scan_log.is_expanded() is True
    win2._scan_log.clear_logs()
    assert win2._scan_log.entry_count == 0
    assert sanitize_log_message("api_key=abc12345") == "[REDACTED]"
    win2.close()


# ---------------------------------------------------------------------------
# 2. Android Manifest Viewer & Malformed Manifest Tests
# ---------------------------------------------------------------------------

def test_manifest_viewer_valid_malformed_and_missing_states(tmp_path):
    _app()
    panel = ManifestViewerPanel()
    panel.show()  # Required for isVisible() to return True in offscreen Qt

    valid_xml = """<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.shop"
        android:versionName="2.1.0"
        android:versionCode="42">
        <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
        <uses-permission android:name="android.permission.CAMERA" />
        <uses-permission android:name="android.permission.INTERNET" />
        <application
            android:label="ShopDemo"
            android:debuggable="true"
            android:allowBackup="false"
            android:usesCleartextTraffic="true">
            <activity android:name=".MainActivity" android:exported="true">
                <intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>
            </activity>
            <service android:name=".SyncService" android:exported="false" />
            <receiver android:name=".PushReceiver" android:permission="com.example.PERM" />
            <provider android:name=".DataProvider" android:exported="true" />
        </application>
    </manifest>
    """
    summary = extract_manifest_summary(xml_text=valid_xml)
    assert summary["available"] is True
    assert summary["package_name"] == "com.example.shop"
    assert summary["app_name"] == "ShopDemo"
    assert summary["min_sdk"] == "24"
    assert summary["target_sdk"] == "34"
    assert summary["debuggable"] == "true"
    assert len(summary["activities"]) == 1
    assert len(summary["services"]) == 1
    assert len(summary["receivers"]) == 1
    assert len(summary["providers"]) == 1
    assert summary["permissions"] == [
        "android.permission.CAMERA",
        "android.permission.INTERNET",
    ]

    panel.set_manifest_data(summary)
    assert panel._splitter.isVisible()
    assert not panel._empty.isVisible()
    assert "com.example.shop" in panel._status_lbl.text()
    top_labels = [panel._tree.topLevelItem(i).text(0) for i in range(panel._tree.topLevelItemCount())]
    assert any("Application Metadata" in t for t in top_labels)
    assert any("Activities (1)" in t for t in top_labels)
    assert any("Services (1)" in t for t in top_labels)
    assert any("Broadcast Receivers (1)" in t for t in top_labels)
    assert any("Content Providers (1)" in t for t in top_labels)

    # Raw XML preview toggle works cleanly
    assert panel._btn_toggle_xml.isEnabled()
    assert not panel._xml_edit.isVisible()
    panel._btn_toggle_xml.click()
    assert panel._xml_edit.isVisible()
    assert "com.example.shop" in panel._xml_edit.toPlainText()

    # Malformed XML handled gracefully without exception
    malformed = extract_manifest_summary(xml_text="<manifest><broken")
    assert malformed["available"] is False
    assert "Malformed AndroidManifest.xml" in malformed["error"]
    panel.set_manifest_data(malformed)
    assert panel._notice.isVisible()
    assert panel._empty.isVisible()

    # Missing <application> element produces graceful warning while staying available
    no_app = extract_manifest_summary(
        xml_text='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.only.pkg"/>'
    )
    assert no_app["available"] is True
    assert "missing an <application>" in no_app["error"].lower()
    panel.set_manifest_data(no_app)
    assert panel._notice.isVisible()
    assert panel._splitter.isVisible()

    # MainWindow clearing on ZIP load
    win = MainWindow(settings=_temp_settings(tmp_path))
    zp = tmp_path / "proj.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("app.py", "print('hi')\n")
    assert win._validate_and_load_file(str(zp), from_drop=True)
    assert "source project archive" in win._manifest_panel._empty.text_label.text().lower()
    assert "source project archive" in win._permission_panel._empty.text_label.text().lower()
    win.close()


# ---------------------------------------------------------------------------
# 3. Permission Analysis Tests
# ---------------------------------------------------------------------------

def test_permission_classification_and_panel_filtering():
    _app()

    cam = classify_android_permission("android.permission.CAMERA")
    net = classify_android_permission("android.permission.INTERNET")
    ovr = classify_android_permission("android.permission.SYSTEM_ALERT_WINDOW")
    cst = classify_android_permission("com.example.permission.SYNC_DATA")

    assert cam["classification"] == "Dangerous"
    assert cam["risk"] == "Elevated"
    assert net["classification"] == "Normal"
    assert net["risk"] == "Low"
    assert ovr["classification"] == "Special / Privileged"
    assert ovr["risk"] == "High Sensitivity"
    assert cst["classification"] == "Custom / Third-Party"
    assert cst["risk"] == "Review"

    # Guidance must explain security relevance without falsely labeling permissions as exploits
    for item in (cam, net, ovr, cst):
        assert len(item["relevance"]) > 20
        assert "exploitable vulnerability" not in item["relevance"].lower()

    panel = PermissionAnalysisPanel()
    panel.set_permissions([
        "android.permission.CAMERA",
        "android.permission.READ_SMS",
        "android.permission.INTERNET",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "com.example.permission.SYNC_DATA",
    ])
    assert "5 permission(s)" in panel._summary_lbl.text()
    assert "2 Dangerous" in panel._summary_lbl.text()
    assert "1 Special" in panel._summary_lbl.text()
    assert "1 Normal" in panel._summary_lbl.text()
    assert "1 Custom" in panel._summary_lbl.text()

    # Filter to Dangerous only
    panel._filter_group.buttons()[1].click()  # Dangerous
    assert panel._tree.topLevelItemCount() == 1
    assert "Dangerous Permissions (2)" in panel._tree.topLevelItem(0).text(0)

    # Filter to Normal only
    panel._filter_group.buttons()[3].click()  # Normal
    assert panel._tree.topLevelItemCount() == 1
    assert "Normal Permissions (1)" in panel._tree.topLevelItem(0).text(0)

    # Restore All and verify selecting item updates detail guidance note
    panel._filter_group.buttons()[0].click()
    first_child = panel._tree.topLevelItem(0).child(0)
    panel._tree.setCurrentItem(first_child)
    assert first_child.text(0) in panel._detail_note.text()


# ---------------------------------------------------------------------------
# 4. False Positive Context Menu, Visual Distinction & Export Preservation
# ---------------------------------------------------------------------------

def test_false_positive_marking_unmarking_visual_and_exports(tmp_path, monkeypatch):
    _app()
    fp_dir = tmp_path / "fp_store"
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    from app.core.false_positive_store import _invalidate_cache
    _invalidate_cache()

    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()  # Required for isVisible() to return True in offscreen Qt
    findings = _load_sample_findings(win)
    target = findings[0]
    orig_id = target["id"]
    orig_evidence = target["evidence"]

    # Open context menu on row 0
    idx0 = win._findings_proxy.index(0, 0)
    menu = win._build_findings_context_menu(idx0)
    assert menu is not None
    actions = {act.text(): act for act in menu.actions() if not act.isSeparator()}
    assert "Mark as False Positive" in actions
    assert "Remove False Positive status" in actions
    assert actions["Mark as False Positive"].isEnabled()
    assert not actions["Remove False Positive status"].isEnabled()

    # Mark as False Positive -> preserved in place, original ID & evidence untouched
    actions["Mark as False Positive"].trigger()
    assert win._findings_table.rowCount() == 2
    assert len(win._scan_results["findings"]) == 2
    assert target["id"] == orig_id
    assert target["evidence"] == orig_evidence
    assert is_finding_false_positive(target)
    assert target["status"] == "False Positive"
    assert "(1 false positive)" in win._findings_count.text()

    # Verify visual strike-through & muted foreground on model row 0
    src_idx = win._findings_model.index(0, 2)
    font = win._findings_model.data(src_idx, Qt.ItemDataRole.FontRole)
    assert isinstance(font, QFont) and font.strikeOut()
    fg = win._findings_model.data(win._findings_model.index(0, 1), Qt.ItemDataRole.ForegroundRole)
    assert isinstance(fg, QColor)

    # Open details dialog shows updated False Positive status cleanly
    dlg = win._open_finding_detail(target)
    assert dlg._meta_labels["status"].text() == "False Positive"

    # CSV and PDF exports preserve False Positive status alongside ID & evidence
    csv_out = tmp_path / "fp_report.csv"
    pdf_out = tmp_path / "fp_report.pdf"
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(csv_out), "")):
        win._export_csv()
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(pdf_out), "")):
        win._export_pdf()

    with open(csv_out, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    fp_rows = [r for r in rows if r["Finding ID"] == orig_id]
    assert len(fp_rows) == 1
    assert fp_rows[0]["Status"] == "False Positive"
    assert fp_rows[0]["Evidence"] == orig_evidence
    assert pdf_out.is_file() and pdf_out.stat().st_size > 0

    # Re-open context menu -> Remove False Positive status now enabled
    menu2 = win._build_findings_context_menu(idx0)
    actions2 = {act.text(): act for act in menu2.actions() if not act.isSeparator()}
    assert not actions2["Mark as False Positive"].isEnabled()
    assert actions2["Remove False Positive status"].isEnabled()
    actions2["Remove False Positive status"].trigger()

    assert not is_finding_false_positive(target)
    assert target["status"] == "Confirmed"
    # Dialog is refreshed automatically via _set_finding_false_positive -> _detail_dialog.set_finding(finding)
    assert dlg._meta_labels["status"].text() == "Confirmed"
    assert "false positive" not in win._findings_count.text().lower()
    win.close()


# ---------------------------------------------------------------------------
# 5. Syntax Highlighting Tests
# ---------------------------------------------------------------------------

def test_syntax_highlighting_detection_formats_and_fallback(tmp_path):
    _app()
    assert detect_language_from_filename("app/views.py") == "python"
    assert detect_language_from_filename("MainActivity.java") == "java"
    assert detect_language_from_filename("AndroidManifest.xml") == "xml"
    assert detect_language_from_filename("index.php") == "php"
    assert detect_language_from_filename("config.yaml") == "yaml"
    assert detect_language_from_filename("App.smali") == "smali"
    assert detect_language_from_filename("unknown.custombin") == "plain"
    assert detect_language_from_filename("") == "plain"
    assert language_display_name("python") == "Python"

    win = MainWindow(settings=_temp_settings(tmp_path))
    findings = _load_sample_findings(win)

    # Open Python finding -> highlighter uses Python and creates format spans
    dlg = win._open_finding_detail(findings[0])
    assert isinstance(dlg._snippet_highlighter, CodeSyntaxHighlighter)
    assert dlg._snippet_highlighter.language == "python"
    assert "Python" in dlg._snippet_hdr.text()
    assert dlg._snippet_edit.isReadOnly()
    first_block = dlg._snippet_edit.document().firstBlock()
    assert len(first_block.layout().formats()) > 0

    # Unsupported extension falls back gracefully to Plain Text
    unsupported_finding = {
        "id": "GEN-999",
        "severity": "Low",
        "title": "Opaque Data",
        "affected_file": "assets/blob.datx",
        "code_snippet": "arbitrary raw data line 123",
        "evidence": "matched blob",
    }
    dlg.set_finding(unsupported_finding)
    assert dlg._snippet_highlighter.language == "plain"
    assert dlg._snippet_hdr.text() == "Code Snippet"
    assert dlg._snippet_edit.toPlainText() == "arbitrary raw data line 123"
    assert dlg._snippet_edit.isReadOnly()
    win.close()


# ---------------------------------------------------------------------------
# 6. Audit Fixes: FP Persistence Across Restarts & QThread Shutdown Safety
# ---------------------------------------------------------------------------

def test_false_positive_persistence_across_restart_and_rescan(tmp_path, monkeypatch):
    _app()
    fp_dir = tmp_path / "fp_store"
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    from app.core.false_positive_store import _invalidate_cache
    _invalidate_cache()

    s = _temp_settings(tmp_path)

    # Session 1: mark finding 0 as False Positive and close
    win1 = MainWindow(settings=s)
    win1.show()
    findings1 = _load_sample_findings(win1)
    orig_id = findings1[0]["id"]
    orig_evidence = findings1[0]["evidence"]

    idx0 = win1._findings_proxy.index(0, 0)
    menu1 = win1._build_findings_context_menu(idx0)
    actions1 = {act.text(): act for act in menu1.actions() if not act.isSeparator()}
    actions1["Mark as False Positive"].trigger()
    assert findings1[0]["status"] == "False Positive"
    assert findings1[0]["id"] == orig_id
    assert findings1[0]["evidence"] == orig_evidence
    win1.close()

    # Session 2: reopen app and rescan fresh findings with same deterministic IDs
    _invalidate_cache()
    win2 = MainWindow(settings=s)
    win2.show()
    findings2 = _load_sample_findings(win2)
    assert findings2[0]["id"] == orig_id
    assert findings2[0]["evidence"] == orig_evidence
    assert is_finding_false_positive(findings2[0])
    assert findings2[0]["status"] == "False Positive"
    assert "(1 false positive)" in win2._findings_count.text()
    font2 = win2._findings_model.data(
        win2._findings_model.index(0, 2), Qt.ItemDataRole.FontRole
    )
    assert isinstance(font2, QFont) and font2.strikeOut()

    # Unmark False Positive -> restores original "Confirmed" status and persists
    idx0_2 = win2._findings_proxy.index(0, 0)
    menu2 = win2._build_findings_context_menu(idx0_2)
    actions2 = {act.text(): act for act in menu2.actions() if not act.isSeparator()}
    actions2["Remove False Positive status"].trigger()
    assert not is_finding_false_positive(findings2[0])
    assert findings2[0]["status"] == "Confirmed"
    win2.close()

    # Session 3: reopen app and rescan -> remains unmarked
    _invalidate_cache()
    win3 = MainWindow(settings=s)
    win3.show()
    findings3 = _load_sample_findings(win3)
    assert not is_finding_false_positive(findings3[0])
    assert findings3[0]["status"] == "Confirmed"
    win3.close()


def test_qthread_shutdown_safety_cancels_workers_and_handles_repeated_close(tmp_path):
    import threading
    import time
    from PySide6.QtCore import QObject, QThread, Signal, Slot
    from PySide6.QtGui import QCloseEvent

    class _CooperativeWorker(QObject):
        finished = Signal()

        def __init__(self) -> None:
            super().__init__()
            self._cancel = threading.Event()
            self.cancel_called = False

        def request_cancel(self) -> None:
            self.cancel_called = True
            self._cancel.set()

        @Slot()
        def run(self) -> None:
            while not self._cancel.is_set():
                time.sleep(0.02)
            self.finished.emit()

    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    scan_thread = QThread()
    scan_worker = _CooperativeWorker()
    scan_worker.moveToThread(scan_thread)
    scan_thread.started.connect(scan_worker.run)
    scan_worker.finished.connect(scan_thread.quit)
    scan_worker.finished.connect(scan_worker.deleteLater)
    scan_thread.finished.connect(win._on_scan_thread_done)
    scan_thread.finished.connect(scan_thread.deleteLater)

    win._scan_thread = scan_thread
    win._scan_worker = scan_worker
    scan_thread.start()

    # Wait briefly until thread is actively running
    for _ in range(50):
        if scan_thread.isRunning():
            break
        time.sleep(0.01)
    assert scan_thread.isRunning()

    # Re-entrant closeEvent while shutdown is already in progress must be ignored safely
    win._shutting_down = True
    dup_event = QCloseEvent()
    win.closeEvent(dup_event)
    assert not dup_event.isAccepted()
    win._shutting_down = False

    # Normal close must cancel worker and wait for thread to finish cleanly
    assert win.close() is True
    assert scan_worker.cancel_called is True
    assert win._scan_thread is None


