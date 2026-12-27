"""Regression tests for the 8 Independent Integration Audit Fixes."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

from PySide6.QtCore import QPoint, QSettings, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QGraphicsSimpleTextItem
import pytest

from app.core import theme
from app.core.audit import log_event, query_events
from app.core.malware_signatures import add_custom_signature
from app.core.scan_history import load_scan_history
from app.gui.main_window import MainWindow


@pytest.fixture(autouse=True)
def _isolate_history_and_fp(tmp_path: Path, monkeypatch):
    hist_dir = tmp_path / "history"
    fp_dir = tmp_path / "fp"
    hist_dir.mkdir(parents=True, exist_ok=True)
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: hist_dir)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)


def _pump_until(cond, timeout: float = 8.0) -> None:
    app = QApplication.instance()
    deadline = time.monotonic() + timeout
    while not cond() and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)
    app.processEvents()


def test_fix1_restore_scan_from_history_apk_and_source_backend(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "fix1.ini"), QSettings.Format.IniFormat))
    try:
        # 1) Record an APK scan
        apk_res = {
            "success": True,
            "canceled": False,
            "apk_path": str(tmp_path / "demo_app.apk"),
            "sha256": "a" * 64,
            "scan_mode": "Quick Scan",
            "findings": [
                {
                    "id": "APK-HIST-1",
                    "rule_id": "MAN001",
                    "title": "Exported Activity",
                    "severity": "High",
                    "confidence": "High",
                    "affected_file": "AndroidManifest.xml",
                }
            ],
            "summary": {"total_findings": 1, "severity_counts": {"High": 1}, "scan_duration": 0.4},
            "metadata": {"package_name": "com.audit.demo", "file_name": "demo_app.apk"},
        }
        win._apk_path = apk_res["apk_path"]
        win._sha256 = apk_res["sha256"]
        win._on_scan_completed(apk_res)

        # 2) Record a Source/Backend ZIP archive scan via _on_sb_scan_completed
        sb_zip_res = {
            "success": True,
            "canceled": False,
            "project_path": str(tmp_path / "backend_api.zip"),
            "input_type": "project_archive",
            "sha256": "b" * 64,
            "scan_mode": "Standard Scan",
            "findings": [
                {
                    "id": "SB-ZIP-1",
                    "rule_id": "BSQL001",
                    "title": "SQL Injection in API",
                    "severity": "Critical",
                    "confidence": "High",
                    "affected_file": "api/users.py",
                }
            ],
            "summary": {"total_findings": 1, "severity_counts": {"Critical": 1}, "scan_duration": 0.6},
            "metadata": {"package_name": "backend_api.zip", "file_name": "backend_api.zip", "input_type": "project_archive"},
        }
        win._sb_project_path = sb_zip_res["project_path"]
        win._on_sb_scan_completed(sb_zip_res)

        # 3) Record a Source/Backend individual-file scan
        sb_files_res = {
            "success": True,
            "canceled": False,
            "input_type": "source_files",
            "scan_mode": "Standard Scan",
            "findings": [
                {
                    "id": "SB-FILE-1",
                    "rule_id": "BENV001",
                    "title": "Hardcoded Secret Key",
                    "severity": "High",
                    "confidence": "High",
                    "affected_file": "server.py",
                }
            ],
            "summary": {"total_findings": 1, "severity_counts": {"High": 1}, "scan_duration": 0.2},
            "metadata": {
                "package_name": "server.py",
                "app_name": "Source / Backend Analysis",
                "file_name": "server.py",
                "input_type": "source_files",
                "files_count": 1,
            },
        }
        win._sb_project_path = None
        win._sb_file_paths = [str(tmp_path / "server.py")]
        win._on_sb_scan_completed(sb_files_res)

        history = load_scan_history()
        assert len(history) == 3

        apk_id = next(r["scan_id"] for r in history if r["file_name"] == "demo_app.apk")
        sb_zip_id = next(r["scan_id"] for r in history if r["file_name"] == "backend_api.zip")
        sb_file_id = next(r["scan_id"] for r in history if r["file_name"] == "server.py")

        # Restore Source/Backend ZIP -> routes to Source/Backend page and updates _sb_scan_results
        win._restore_scan_from_history(sb_zip_id, navigate=True)
        app.processEvents()
        assert win._pages.currentWidget() is win._source_backend_page
        assert win._sb_scan_results is not None
        assert win._sb_scan_results["_history_scan_id"] == sb_zip_id
        assert win._sb_findings_model.finding_at(0)["id"] == "SB-ZIP-1"
        assert "Archive" in win._sb_lbl_input_type.text()

        # Restore Source/Backend file -> routes to Source/Backend page
        win._restore_scan_from_history(sb_file_id, navigate=True)
        app.processEvents()
        assert win._pages.currentWidget() is win._source_backend_page
        assert win._sb_scan_results["_history_scan_id"] == sb_file_id
        assert win._sb_findings_model.finding_at(0)["id"] == "SB-FILE-1"
        assert "Individual Source Files" in win._sb_lbl_input_type.text()

        # Restore APK -> routes to APK Analysis page and preserves APK metadata
        win._restore_scan_from_history(apk_id, navigate=True)
        app.processEvents()
        assert win._pages.currentWidget() is win._scroll
        assert win._scan_results is not None
        assert win._scan_results["_history_scan_id"] == apk_id
        assert win._findings_model.finding_at(0)["id"] == "APK-HIST-1"
        assert win._lbl_package.text() == "com.audit.demo"

        # History must remain 3 (restoring never creates duplicate records)
        assert len(load_scan_history()) == 3
    finally:
        win.close()


def test_fix2_findings_hub_context_menu_and_false_positive_sync(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "fix2.ini"), QSettings.Format.IniFormat))
    try:
        finding = {
            "id": "HUB-FP-001",
            "rule_id": "SQL001",
            "title": "Unparameterized Query",
            "severity": "High",
            "confidence": "Medium",
            "affected_file": "db.py",
        }
        win._on_scan_completed({
            "success": True,
            "canceled": False,
            "apk_path": str(tmp_path / "hub.apk"),
            "scan_mode": "Quick Scan",
            "findings": [finding],
            "summary": {"total_findings": 1, "severity_counts": {"High": 1}, "scan_duration": 0.1},
            "metadata": {"package_name": "com.hub.fp"},
        })
        win._sidebar.set_current(3)
        win._on_page_selected(3)
        app.processEvents()

        assert win._hub_findings_model.rowCount() == 1
        hub_idx = win._hub_findings_proxy.index(0, 0)
        menu = win._build_findings_context_menu(hub_idx, table=win._hub_findings_table)
        assert menu is not None
        actions = {a.text(): a for a in menu.actions() if not a.isSeparator()}
        assert "Mark as False Positive" in actions
        assert actions["Mark as False Positive"].isEnabled()

        # Trigger FP toggle directly via context menu action
        actions["Mark as False Positive"].trigger()
        app.processEvents()

        assert win._hub_findings_model.finding_at(0)["false_positive"] is True
        assert win._findings_model.finding_at(0)["false_positive"] is True
        evts = query_events(event_type="finding_fp_toggled")
        assert any(e.get("finding_id") == "HUB-FP-001" and e.get("new_state") is True for e in evts)

        # Toggle back off
        menu2 = win._build_findings_context_menu(hub_idx, table=win._hub_findings_table)
        actions2 = {a.text(): a for a in menu2.actions() if not a.isSeparator()}
        actions2["Remove False Positive status"].trigger()
        app.processEvents()
        assert win._hub_findings_model.finding_at(0)["false_positive"] is False
    finally:
        win.close()


def test_fix3_audit_trail_new_event_filters(tmp_path: Path):
    win = MainWindow(settings=QSettings(str(tmp_path / "fix3.ini"), QSettings.Format.IniFormat))
    try:
        av = win._audit_view
        expected_events = [
            "remediation_status_changed",
            "regression_analysis_completed",
            "malware_scan_completed",
            "malware_protection_scan_completed",
            "malware_false_positive_reported",
            "malware_threat_removed",
            "malware_file_quarantined",
            "malware_file_restored",
            "malware_quarantine_deleted",
        ]
        combo_items = [av._filter_event_type.itemText(i) for i in range(av._filter_event_type.count())]
        for ev in expected_events:
            assert ev in combo_items, f"Missing event filter entry: {ev}"
            log_event(ev, project="audit-filter-test")

        av.refresh()
        for ev in ("remediation_status_changed", "regression_analysis_completed", "malware_file_quarantined"):
            av._filter_event_type.setCurrentText(ev)
            assert av._table.rowCount() >= 1
            assert all(av._table.item(r, 1).text() == ev for r in range(av._table.rowCount()))
    finally:
        win.close()


def test_fix4_risk_prioritization_finding_selected_opens_context(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "fix4.ini"), QSettings.Format.IniFormat))
    try:
        finding = {
            "id": "RISK-SEL-1",
            "rule_id": "BJWT002",
            "title": "JWT Signature Verification Disabled",
            "severity": "Critical",
            "confidence": "High",
            "proof_level": "Confirmed",
            "affected_file": "auth.py",
        }
        win._on_scan_completed({
            "success": True,
            "canceled": False,
            "apk_path": str(tmp_path / "risk.apk"),
            "scan_mode": "Quick Scan",
            "findings": [finding],
            "summary": {"total_findings": 1, "severity_counts": {"Critical": 1}, "scan_duration": 0.1},
            "metadata": {"package_name": "com.risk.test"},
        })
        win._sidebar.set_current(3)
        win._on_page_selected(3)
        win._findings_hub_tabs.setCurrentWidget(win._risk_view)
        app.processEvents()

        assert win._risk_view._table.rowCount() == 1
        win._risk_view._table.cellDoubleClicked.emit(0, 0)
        app.processEvents()

        assert win._detail_dialog is not None
        assert win._detail_dialog.isVisible()
        assert win._detail_dialog.current_finding.get("id") == "RISK-SEL-1"
    finally:
        win.close()


def test_fix5_governance_dashboard_refresh_requested_single_connection(tmp_path: Path, monkeypatch):
    win = MainWindow(settings=QSettings(str(tmp_path / "fix5.ini"), QSettings.Format.IniFormat))
    try:
        calls = []
        orig_refresh = win._governance_dashboard.refresh
        monkeypatch.setattr(
            win._governance_dashboard,
            "refresh",
            lambda: (calls.append("gov"), orig_refresh())[1],
        )
        win._governance_dashboard.refresh_requested.emit()
        assert calls == ["gov"]
    finally:
        win.close()


@pytest.mark.usefixtures("gui_clamav_database")
def test_fix6_protection_center_inline_rescan_progress_and_cancel(tmp_path: Path):
    app = QApplication.instance()
    payload = b"harmless-rescan-inline-progress-artifact"
    add_custom_signature(hashlib.sha256(payload).hexdigest(), "Lab.Rescan.Inline", severity="High")
    target = tmp_path / "rescan_target.bin"
    target.write_bytes(payload)

    win = MainWindow(settings=QSettings(str(tmp_path / "fix6.ini"), QSettings.Format.IniFormat))
    try:
        pc = win._protection_center_view
        pc.set_section(3)
        assert pc.start_scan(
            target_path=target,
            scan_mode="Custom File Scan",
            progress_panel=pc._custom_refs["progress"],
            log_box=pc._custom_refs["log_box"],
            start_btn=pc._custom_refs["start_btn"],
            cancel_btn=pc._custom_refs["cancel_btn"],
        )
        _pump_until(lambda: pc._thread is None or not pc._thread.isRunning())
        assert pc._th_table.rowCount() >= 1

        # Threat Results inline re-scan
        pc.rescan_last_target()
        assert pc._th_rescan_progress.isHidden() is False
        assert pc._th_rescan_log.isHidden() is False
        _pump_until(lambda: pc._thread is None or not pc._thread.isRunning())
        assert pc._th_rescan_btn.isEnabled() is True
        assert pc._th_cancel_btn.isEnabled() is False

        # Scan History inline re-scan + cooperative cancel
        pc.set_section(6)
        assert pc._h_table.rowCount() >= 1
        pc._h_table.selectRow(0)
        app.processEvents()
        pc._ui_rescan_history_selected()
        assert pc._h_rescan_progress.isHidden() is False
        assert pc._h_rescan_log.isHidden() is False
        pc.cancel_scan()
        _pump_until(lambda: pc._thread is None or not pc._thread.isRunning())
        assert pc._h_rescan_btn.isEnabled() is True
        assert pc._h_cancel_btn.isEnabled() is False
    finally:
        win.close()


def test_fix7_and_fix8_readability_contrast_tokens(tmp_path: Path):
    win = MainWindow(settings=QSettings(str(tmp_path / "fix78.ini"), QSettings.Format.IniFormat))
    try:
        # Fix 7: Risk Prioritization _detail_text uses primary light text color (GRAY_6)
        style_risk = win._risk_view._detail_text.styleSheet()
        assert theme.GRAY_6 in style_risk
        assert theme.GRAY_2 not in style_risk

        # Fix 8a: Security Graph node labels use crisp light text color (GRAY_6)
        win._security_graph_view.set_scan_data(
            findings=[{"id": "G1", "rule_id": "R1", "title": "Graph Node", "severity": "High", "affected_file": "a.py"}],
            apk_metadata={"package_name": "com.graph.contrast"},
        )
        text_items = [
            item for item in win._security_graph_view._canvas._scene.items()
            if isinstance(item, QGraphicsSimpleTextItem)
        ]
        assert text_items
        assert text_items[0].brush().color() == QColor(theme.GRAY_6)

        # Fix 8b: VirusScannerView SHA-256 label uses high-contrast GRAY_6
        sha_style = win._virus_scanner_view._sha_label.styleSheet()
        assert theme.GRAY_6 in sha_style
        assert theme.GRAY_4 not in sha_style
    finally:
        win.close()
